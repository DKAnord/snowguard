"""Schema packer, EXPLAIN cost preflight, PII-redacted snapshots & TTL query cache."""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections.abc import Sequence
from typing import TYPE_CHECKING, Any

from snowguard.audit import append_audit_log as append_audit_log
from snowguard.audit import record_audit_event
from snowguard.config import GuardPolicy
from snowguard.errors import SnowguardError, SnowguardPolicyError
from snowguard.redact import dumps_strict_json, is_pii_column, scrub_text_pii
from snowguard.semantic import rank_tables_by_search
from snowguard.sql_guard import STAGING_TABLE_RE, analyze_sql, enforce_sql_policy
from snowguard.storage import (
    QueryCache as QueryCache,
)
from snowguard.storage import (
    export_twin_snapshot as export_twin_snapshot,
)

if TYPE_CHECKING:
    from snowguard.client import GuardedSnowflakeClient

_DOTTED_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_$]*(\.[A-Za-z_][A-Za-z0-9_$]*){0,2}$")


def validate_dotted_identifier(value: str, label: str = "identifier") -> str:
    """Validate a 1-to-3-part Snowflake identifier before interpolating into SHOW/DESCRIBE."""
    cleaned = str(value or "").strip()
    if not _DOTTED_IDENT_RE.fullmatch(cleaned):
        raise SnowguardPolicyError(f"Invalid {label} identifier: {value!r}.")
    return cleaned


def _parse_show_columns_data_type(raw_type: Any) -> tuple[str, bool]:
    """Normalize Snowflake `SHOW COLUMNS` JSON `data_type` into compact SQL type + nullable."""
    text = str(raw_type or "").strip()
    if not text.startswith("{"):
        return text, True
    try:
        obj = json.loads(text)
    except ValueError:
        return text, True
    if not isinstance(obj, dict):
        return text, True
    nullable = bool(obj.get("nullable", True))
    kind = str(obj.get("type") or "").strip().upper()
    if kind == "FIXED":
        prec = obj.get("precision")
        scale = obj.get("scale")
        if prec == 38 and scale == 0:
            return "NUMBER", nullable
        if prec is not None and scale is not None:
            return f"NUMBER({prec},{scale})", nullable
        return "NUMBER", nullable
    return (kind or text), nullable


def _schema_pack_from_show_columns(
    client: GuardedSnowflakeClient,
    *,
    database: str | None,
    schema: str | None,
    max_tables: int = 25,
) -> dict[str, list[dict[str, Any]]] | None:
    db_s = validate_dotted_identifier(database, "database") if database else None
    sch_s = validate_dotted_identifier(schema, "schema") if schema else None
    if db_s and client.policy.is_excluded(db_s, "database"):
        raise SnowguardPolicyError(f"Access to excluded database '{db_s}' is blocked by policy.")
    if sch_s and client.policy.is_excluded(sch_s, "schema"):
        raise SnowguardPolicyError(f"Access to excluded schema '{sch_s}' is blocked by policy.")
    if sch_s and not db_s and client._twin is None:
        try:
            prof_db = client._resolve_profile().database
        except (SnowguardError, FileNotFoundError):
            prof_db = None
        if prof_db:
            db_s = validate_dotted_identifier(prof_db, "database")
    if db_s and sch_s:
        sql = f"SHOW COLUMNS IN SCHEMA {db_s}.{sch_s}"
    elif sch_s:
        sql = f"SHOW COLUMNS IN SCHEMA {sch_s}"
    elif db_s:
        sql = f"SHOW COLUMNS IN DATABASE {db_s}"
    else:
        sql = "SHOW COLUMNS"
    safe_sql = enforce_sql_policy(sql, GuardPolicy(read_only=True, max_rows=0))
    try:
        _, rows = client._execute_live(safe_sql, max_fetch_rows=25_000)
    except Exception:
        return None
    if not rows:
        return {}
    sample_keys = {str(k).lower() for k in rows[0]}
    if "table_name" not in sample_keys:
        return None
    grouped: dict[str, list[dict[str, Any]]] = {}
    for raw in rows:
        low = {str(k).lower(): v for k, v in raw.items()}
        db_name = str(low.get("database_name") or "").strip()
        sch_name = str(low.get("schema_name") or "").strip()
        tbl = str(low.get("table_name") or "").strip()
        if (
            not tbl
            or (db_name and client.policy.is_excluded(db_name, "database"))
            or (sch_name and client.policy.is_excluded(sch_name, "schema"))
            or client.policy.is_excluded(tbl, "table")
        ):
            continue
        col_name = str(low.get("column_name") or "").strip()
        if not col_name:
            continue
        qual_tbl = ".".join(part for part in (db_name, sch_name, tbl) if part)
        norm_type, is_nullable = _parse_show_columns_data_type(low.get("data_type"))
        col_entry: dict[str, Any] = {
            "name": col_name.upper(),
            "type": norm_type,
            "nullable": is_nullable,
            "pii_redacted": bool(client.policy.redact_pii and is_pii_column(col_name)),
        }
        raw_comment = str(low.get("comment") or "").strip()
        if raw_comment:
            cleaned = scrub_text_pii(raw_comment) if client.policy.redact_pii else raw_comment
            col_entry["comment"] = (cleaned[:57] + "...") if len(cleaned) > 60 else cleaned
        grouped.setdefault(qual_tbl, []).append(col_entry)
    return grouped


def build_schema_pack(
    client: GuardedSnowflakeClient,
    *,
    tables: Sequence[str] | None = None,
    database: str | None = None,
    schema: str | None = None,
    max_tables: int = 25,
    search: str | None = None,
) -> dict[str, Any]:
    """Build a compact Markdown schema digest with `[PII]`, `[STAGING]`, and optional search ranking."""
    t0 = time.perf_counter()
    limit = min(max(1, max_tables), 200)
    table_map: dict[str, list[dict[str, Any]]] | None = None
    if not tables and client._twin is None:
        table_map = _schema_pack_from_show_columns(
            client, database=database, schema=schema, max_tables=limit
        )

    if table_map is None:
        if tables:
            candidates = [
                str(t).strip()
                for t in tables
                if str(t).strip()
                and not client.policy.is_excluded(str(t).strip().split(".")[-1], "table")
            ]
        else:
            candidates = client.list_objects("tables", database=database, schema=schema)
        chosen = candidates if (search and not tables) else candidates[:limit]
        table_map = {tbl: client.describe_table(tbl) for tbl in chosen}

    table_map = rank_tables_by_search(table_map, search, limit)
    lines = [f"# Schema Pack ({client.backend_name}, {len(table_map)} table(s))"]
    pii_total = 0

    for tbl, cols in table_map.items():
        short_name = tbl.split(".")[-1].strip('"')
        tag = " [STAGING: use QUALIFY dedup]" if STAGING_TABLE_RE.search(short_name) else ""
        parts: list[str] = []
        for col in cols:
            label = f"{col['name']}:{col['type']}"
            if col.get("pii_redacted"):
                pii_total += 1
                label += " [PII]"
            if col.get("comment"):
                label += f" /* {str(col['comment']).replace('*/', '')} */"
            parts.append(label)
        lines.append(f"- {tbl}{tag} ({', '.join(parts)})")

    record_audit_event(
        client.policy.audit_log_path,
        event="schema_pack",
        status="ok",
        backend=client.backend_name,
        identity=client._identity_label(),
        row_count=len(table_map),
        elapsed_ms=(time.perf_counter() - t0) * 1000.0,
    )
    return {
        "backend": client.backend_name,
        "table_count": len(table_map),
        "pii_columns_total": pii_total,
        "tables": table_map,
        "markdown": "\n".join(lines),
    }


def _extract_explain_stats(
    rows: list[dict[str, Any]], *, redact_pii: bool = True
) -> tuple[int | None, int | None, int | None, str]:
    if not rows:
        return None, None, None, ""
    first_val = next(iter(rows[0].values()), "")
    raw_text = first_val if isinstance(first_val, str) else dumps_strict_json(first_val)
    preview = (scrub_text_pii(raw_text) if redact_pii else raw_text)[:600]
    try:
        parsed = json.loads(raw_text)
    except ValueError:
        return None, None, None, preview
    if not isinstance(parsed, dict):
        return None, None, None, preview
    gstats = parsed.get("GlobalStats") or parsed.get("globalStats") or {}
    if not isinstance(gstats, dict):
        gstats = {}
    p_total = int(gstats["partitionsTotal"]) if "partitionsTotal" in gstats else None
    p_assigned = int(gstats["partitionsAssigned"]) if "partitionsAssigned" in gstats else None
    b_assigned = int(gstats["bytesAssigned"]) if "bytesAssigned" in gstats else None
    return p_assigned, p_total, b_assigned, preview


def explain_query_cost(
    client: GuardedSnowflakeClient,
    sql: str,
    *,
    max_bytes_assigned: int = 10_000_000_000,
    warn_partition_ratio: float = 0.8,
    min_partitions_for_ratio_warn: int = 10,
) -> dict[str, Any]:
    """Run compile-time cost preflight (`EXPLAIN USING JSON` or Twin `EXPLAIN`)."""
    t0 = time.perf_counter()
    raw_hash = hashlib.sha256(sql.encode("utf-8")).hexdigest()
    prev = client.policy
    explain_policy = GuardPolicy(
        read_only=True,
        allow_write=False,
        max_rows=0,
        max_result_bytes=prev.max_result_bytes,
        redact_pii=prev.redact_pii,
        block_select_star=prev.block_select_star,
        exclude_databases=prev.exclude_databases,
        exclude_schemas=prev.exclude_schemas,
        exclude_tables=prev.exclude_tables,
        audit_log_path=prev.audit_log_path,
    )
    try:
        safe_sql = enforce_sql_policy(sql, explain_policy)
        first_word = safe_sql.lstrip().split(None, 1)[0].upper()
        if first_word not in {"SELECT", "WITH"}:
            raise SnowguardPolicyError(
                f"explain accepts only SELECT or WITH queries; got '{first_word}'."
            )
    except SnowguardError as exc:
        record_audit_event(
            prev.audit_log_path,
            event="policy_rejected",
            status="rejected",
            backend=client.backend_name,
            identity=client._identity_label(),
            sql_sha256=raw_hash,
            error_type=type(exc).__name__,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        )
        raise

    sql_hash = hashlib.sha256(safe_sql.encode("utf-8")).hexdigest()
    static_findings = analyze_sql(safe_sql)
    warnings: list[str] = []
    estimate_unavailable = False
    p_assigned: int | None = None
    p_total: int | None = None
    b_assigned: int | None = None
    p_ratio: float | None = None
    plan_preview: list[str] = []

    if client._twin is not None:
        prefix = "EXPLAIN QUERY PLAN" if client._twin.engine == "sqlite" else "EXPLAIN"
        try:
            _, rows = client._twin.execute(f"{prefix} {safe_sql}")
            plan_preview = [
                " | ".join(str(v) for v in row.values()) for row in rows[:20]
            ]
            if not rows:
                estimate_unavailable = True
                warnings.append("Plan estimate unavailable in local twin backend.")
        except Exception as exc:
            estimate_unavailable = True
            plan_preview = [f"Twin EXPLAIN unavailable for dialect expression: {exc}"]
            warnings.append("Plan estimate unavailable in local twin backend.")
        for finding in static_findings:
            if finding.severity == "HIGH":
                warnings.append(f"{finding.rule_id}: {finding.title}")
    else:
        _, rows = client._execute_live(f"EXPLAIN USING JSON {safe_sql}")
        p_assigned, p_total, b_assigned, raw_preview = _extract_explain_stats(
            rows, redact_pii=client.policy.redact_pii
        )
        plan_preview = [raw_preview] if raw_preview else []
        if not rows or (p_total is None and b_assigned is None):
            estimate_unavailable = True
            warnings.append("Plan estimate unavailable: EXPLAIN returned no GlobalStats.")
        if b_assigned is not None and b_assigned > max_bytes_assigned:
            warnings.append(
                f"Estimated scan {b_assigned / 1e9:.2f} GB exceeds threshold "
                f"{max_bytes_assigned / 1e9:.2f} GB."
            )
        if p_total is not None and p_assigned is not None and p_total > 0:
            p_ratio = round(p_assigned / p_total, 4)
            if p_total >= min_partitions_for_ratio_warn and p_ratio >= warn_partition_ratio:
                warnings.append(
                    f"Poor pruning: {p_assigned}/{p_total} micro-partitions assigned "
                    f"({p_ratio * 100:.1f}% >= {warn_partition_ratio * 100:.0f}%)."
                )

    status = "unknown" if estimate_unavailable else ("warn" if warnings else "pass")
    if client.policy.redact_pii:
        plan_preview = [scrub_text_pii(line) for line in plan_preview]
    record_audit_event(
        prev.audit_log_path,
        event="explain",
        status=status,
        backend=client.backend_name,
        identity=client._identity_label(),
        sql_sha256=sql_hash,
        elapsed_ms=(time.perf_counter() - t0) * 1000.0,
    )
    return {
        "backend": client.backend_name,
        "status": status,
        "cost_safe": status == "pass",
        "partitions_assigned": p_assigned,
        "partitions_total": p_total,
        "partition_ratio": p_ratio,
        "bytes_assigned": b_assigned,
        "warnings": warnings,
        "static_findings": [f.to_dict() for f in static_findings],
        "plan_preview": plan_preview,
    }
