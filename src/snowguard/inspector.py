"""Schema packer, EXPLAIN cost preflight, PII-redacted snapshots & TTL query cache."""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from snowguard.config import GuardPolicy
from snowguard.errors import SnowguardError, SnowguardPolicyError, SnowguardSecurityError
from snowguard.ide_hook import SECRET_FILE_RE
from snowguard.redact import dumps_strict_json, is_pii_column, scrub_text_pii
from snowguard.semantic import rank_tables_by_search
from snowguard.sql_guard import STAGING_TABLE_RE, analyze_sql, enforce_sql_policy
from snowguard.twin import write_parquet_snapshot

if TYPE_CHECKING:
    from snowguard.client import GuardedSnowflakeClient

_DOTTED_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_$]*(\.[A-Za-z_][A-Za-z0-9_$]*){0,2}$")
_SAFE_STEM_RE = re.compile(r"[^a-z0-9_]+")


def validate_dotted_identifier(value: str, label: str = "identifier") -> str:
    """Validate a 1-to-3-part Snowflake identifier before interpolating into SHOW/DESCRIBE."""
    cleaned = str(value or "").strip()
    if not _DOTTED_IDENT_RE.fullmatch(cleaned):
        raise SnowguardPolicyError(f"Invalid {label} identifier: {value!r}.")
    return cleaned


def append_audit_log(audit_path: Path | None, record: dict[str, Any]) -> None:
    """Append a metadata-only JSON line to `audit_path` or `SNOWGUARD_AUDIT_LOG` when set."""
    env_path = os.environ.get("SNOWGUARD_AUDIT_LOG")
    target = Path(audit_path) if audit_path is not None else (Path(env_path) if env_path else None)
    if target is None:
        return
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        line = dumps_strict_json(record) + "\n"
        with target.open("a", encoding="utf-8") as fh:
            fh.write(line)
        if os.name != "nt":
            target.chmod(0o600)
    except OSError:
        return


class QueryCache:
    """File-backed JSON TTL cache avoiding repeat Snowflake queries and SSO popups."""

    def __init__(self, cache_dir: Path) -> None:
        self.cache_dir = Path(cache_dir)

    def _entry_path(self, key_parts: Sequence[Any]) -> Path:
        raw = dumps_strict_json(list(key_parts))
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        return self.cache_dir / f"{digest}.json"

    def get(self, key_parts: Sequence[Any], ttl_seconds: int) -> dict[str, Any] | None:
        if ttl_seconds <= 0:
            return None
        path = self._entry_path(key_parts)
        if not path.is_file():
            return None
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(payload, dict):
            return None
        saved_at = float(payload.get("saved_at", 0.0))
        if time.time() - saved_at > ttl_seconds:
            return None
        result = payload.get("result")
        return result if isinstance(result, dict) else None

    def put(self, key_parts: Sequence[Any], result_dict: dict[str, Any]) -> None:
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            self.cache_dir.chmod(0o700)
        path = self._entry_path(key_parts)
        tmp_path = path.with_suffix(f".{os.getpid()}.tmp")
        body = dumps_strict_json({"saved_at": time.time(), "result": result_dict}).encode("utf-8")
        flags = os.O_CREAT | os.O_WRONLY | os.O_TRUNC
        fd = os.open(str(tmp_path), flags, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(body)
        os.replace(tmp_path, path)


def _schema_pack_from_show_columns(
    client: GuardedSnowflakeClient,
    *,
    database: str | None,
    schema: str | None,
) -> dict[str, list[dict[str, Any]]] | None:
    if database and schema:
        db_s = validate_dotted_identifier(database, "database")
        sch_s = validate_dotted_identifier(schema, "schema")
        sql = f"SHOW COLUMNS IN SCHEMA {db_s}.{sch_s}"
    elif database:
        db_s = validate_dotted_identifier(database, "database")
        sql = f"SHOW COLUMNS IN DATABASE {db_s}"
    else:
        sql = "SHOW COLUMNS"
    try:
        _, rows = client._execute_live(sql)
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
        tbl = str(low.get("table_name") or "").strip()
        if not tbl or client.policy.is_excluded(tbl, "table"):
            continue
        col_name = str(low.get("column_name") or "").strip()
        if not col_name:
            continue
        col_entry: dict[str, Any] = {
            "name": col_name.upper(),
            "type": str(low.get("data_type") or ""),
            "nullable": True,
            "pii_redacted": bool(client.policy.redact_pii and is_pii_column(col_name)),
        }
        raw_comment = str(low.get("comment") or "").strip()
        if raw_comment:
            cleaned = scrub_text_pii(raw_comment) if client.policy.redact_pii else raw_comment
            col_entry["comment"] = (cleaned[:57] + "...") if len(cleaned) > 60 else cleaned
        grouped.setdefault(tbl, []).append(col_entry)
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
    limit = max(1, max_tables)
    table_map: dict[str, list[dict[str, Any]]] | None = None
    if not tables and client._twin is None:
        table_map = _schema_pack_from_show_columns(client, database=database, schema=schema)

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

    return {
        "backend": client.backend_name,
        "table_count": len(table_map),
        "pii_columns_total": pii_total,
        "tables": table_map,
        "markdown": "\n".join(lines),
    }


def _extract_explain_stats(rows: list[dict[str, Any]]) -> tuple[int | None, int | None, int | None, str]:
    if not rows:
        return None, None, None, ""
    first_val = next(iter(rows[0].values()), "")
    raw_text = first_val if isinstance(first_val, str) else dumps_strict_json(first_val)
    try:
        parsed = json.loads(raw_text)
    except ValueError:
        return None, None, None, raw_text[:600]
    if not isinstance(parsed, dict):
        return None, None, None, raw_text[:600]
    gstats = parsed.get("GlobalStats") or parsed.get("globalStats") or {}
    if not isinstance(gstats, dict):
        gstats = {}
    p_total = int(gstats["partitionsTotal"]) if "partitionsTotal" in gstats else None
    p_assigned = int(gstats["partitionsAssigned"]) if "partitionsAssigned" in gstats else None
    b_assigned = int(gstats["bytesAssigned"]) if "bytesAssigned" in gstats else None
    return p_assigned, p_total, b_assigned, raw_text[:600]


def explain_query_cost(
    client: GuardedSnowflakeClient,
    sql: str,
    *,
    max_bytes_assigned: int = 10_000_000_000,
    warn_partition_ratio: float = 0.8,
    min_partitions_for_ratio_warn: int = 10,
) -> dict[str, Any]:
    """Run compile-time cost preflight (`EXPLAIN USING JSON` or Twin `EXPLAIN`)."""
    safe_sql = enforce_sql_policy(sql, GuardPolicy(read_only=True, max_rows=0))
    first_word = safe_sql.lstrip().split(None, 1)[0].upper()
    if first_word not in {"SELECT", "WITH"}:
        raise SnowguardPolicyError(
            f"explain accepts only SELECT or WITH queries; got '{first_word}'."
        )

    static_findings = analyze_sql(safe_sql)
    warnings: list[str] = []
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
        except Exception as exc:
            plan_preview = [f"Twin EXPLAIN unavailable for dialect expression: {exc}"]
        for finding in static_findings:
            if finding.severity == "HIGH":
                warnings.append(f"{finding.rule_id}: {finding.title}")
    else:
        _, rows = client._execute_live(f"EXPLAIN USING JSON {safe_sql}")
        p_assigned, p_total, b_assigned, raw_preview = _extract_explain_stats(rows)
        plan_preview = [raw_preview] if raw_preview else []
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

    if client.policy.redact_pii:
        plan_preview = [scrub_text_pii(line) for line in plan_preview]
    return {
        "backend": client.backend_name,
        "cost_safe": len(warnings) == 0,
        "partitions_assigned": p_assigned,
        "partitions_total": p_total,
        "partition_ratio": p_ratio,
        "bytes_assigned": b_assigned,
        "warnings": warnings,
        "static_findings": [f.to_dict() for f in static_findings],
        "plan_preview": plan_preview,
    }


def _pyarrow_available() -> bool:
    try:
        import pyarrow  # noqa: F401

        return True
    except ImportError:
        return False


def export_twin_snapshot(
    client: GuardedSnowflakeClient,
    target_or_sql: str,
    out_dir: Path,
    *,
    name: str | None = None,
    fmt: str = "auto",
    max_rows: int = 5_000,
) -> dict[str, Any]:
    """Export a bounded, PII-redacted dataset without overriding client policy restrictions."""
    if max_rows <= 0:
        raise SnowguardPolicyError("snapshot max_rows must be >= 1.")
    if not client.policy.redact_pii:
        raise SnowguardSecurityError("Refusing disk snapshot export with PII redaction disabled.")
    raw_target = target_or_sql.strip()
    if _DOTTED_IDENT_RE.fullmatch(raw_target):
        stem_src = name or raw_target.split(".")[-1]
        sql = f"SELECT * FROM {raw_target}"
    else:
        stem_src = name or "query_snapshot"
        sql = raw_target

    dataset_name = _SAFE_STEM_RE.sub("_", stem_src.strip().lower()).strip("_") or "snapshot"
    if fmt == "parquet" and not _pyarrow_available():
        raise SnowguardError("PyArrow is required for --format parquet. Install snowguard[twin].")
    chosen_fmt = "parquet" if (fmt in {"auto", "parquet"} and _pyarrow_available()) else "csv"

    eff_rows = min(max_rows, client.policy.max_rows) if client.policy.max_rows > 0 else max_rows
    prev = client.policy
    snap_policy = GuardPolicy(
        read_only=True,
        allow_write=False,
        max_rows=eff_rows,
        max_result_bytes=prev.max_result_bytes,
        redact_pii=True,
        block_select_star=prev.block_select_star,
        exclude_databases=prev.exclude_databases,
        exclude_schemas=prev.exclude_schemas,
        exclude_tables=prev.exclude_tables,
        audit_log_path=prev.audit_log_path,
    )
    res = client.query(sql, _policy_override=snap_policy, _bypass_cache=True)

    target_dir = Path(out_dir)
    if target_dir.is_symlink():
        raise SnowguardSecurityError("Refusing to write snapshot through symlink directory.")
    target_dir.mkdir(parents=True, exist_ok=True)
    file_name = f"{dataset_name}.{chosen_fmt}"
    out_file = target_dir / file_name
    manifest_path = target_dir / "manifest.json"
    if out_file.is_symlink() or manifest_path.is_symlink():
        raise SnowguardSecurityError("Refusing to write snapshot through symlink.")
    if SECRET_FILE_RE.search(str(out_file)):
        raise SnowguardSecurityError(f"Refusing to write snapshot to protected path: {out_file}")
    if chosen_fmt == "parquet":
        write_parquet_snapshot(res.rows, out_file)
    else:
        out_file.write_text(res.to_safe_csv(), encoding="utf-8")

    manifest: dict[str, Any] = {"datasets": {}}
    if manifest_path.is_file():
        try:
            loaded = json.loads(manifest_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                manifest = loaded
                manifest.setdefault("datasets", {})
        except ValueError:
            manifest = {"datasets": {}}

    entry = {
        "file": file_name,
        "format": chosen_fmt,
        "row_count": res.row_count,
        "columns": res.columns,
        "redacted_columns": res.redacted_columns,
        "truncated": res.truncated,
        "updated_at_utc": datetime.now(UTC).isoformat(),
    }
    manifest["datasets"][dataset_name] = entry
    manifest_path.write_text(dumps_strict_json(manifest, indent=2) + "\n", encoding="utf-8")
    return {"dataset": dataset_name, "path": str(out_file), "manifest": str(manifest_path), **entry}
