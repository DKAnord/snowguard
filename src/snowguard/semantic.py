"""Object discovery (including native Semantic Views) and keyword schema-linking helpers."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

from snowguard.config import GuardPolicy
from snowguard.errors import SnowguardError, SnowguardPolicyError
from snowguard.redact import is_pii_column, scrub_text_pii

if TYPE_CHECKING:
    from snowguard.client import GuardedSnowflakeClient

_DOTTED_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_$]*(\.[A-Za-z_][A-Za-z0-9_$]*){0,2}$")
_KIND_ALIASES: dict[str, str] = {
    "database": "database",
    "databases": "database",
    "schema": "schema",
    "schemas": "schema",
    "table": "table",
    "tables": "table",
    "view": "view",
    "views": "view",
    "semantic_view": "semantic_view",
    "semantic_views": "semantic_view",
}


def _validate_ident(value: str, label: str = "identifier") -> str:
    cleaned = str(value or "").strip()
    if not _DOTTED_IDENT_RE.fullmatch(cleaned):
        raise SnowguardPolicyError(f"Invalid {label} identifier: {value!r}.")
    return cleaned


def normalize_object_kind(kind: str) -> str:
    """Normalize object kind aliases (`tables`, `views`, `semantic_views`, etc.)."""
    key = kind.strip().lower().replace("-", "_")
    if key not in _KIND_ALIASES:
        raise SnowguardError(f"Unsupported object kind: {kind!r}")
    return _KIND_ALIASES[key]


def check_multipart_exclusions(safe_ident: str, policy: GuardPolicy) -> None:
    """Raise SnowguardPolicyError if any segment of a 1-3 part identifier is excluded."""
    parts = [p.strip('"') for p in safe_ident.split(".")]
    kinds = ("database", "schema", "table")[-len(parts) :]
    for kind, part in zip(kinds, parts[-3:], strict=False):
        if policy.is_excluded(part, kind):
            raise SnowguardPolicyError(f"Access to excluded {kind} '{part}' is blocked by policy.")


def _meta_query(client: GuardedSnowflakeClient, sql: str) -> list[dict[str, Any]]:
    prev = client.policy
    meta_pol = GuardPolicy(
        read_only=True, allow_write=False, max_rows=5_000, max_result_bytes=2_000_000,
        redact_pii=prev.redact_pii, block_select_star=False,
        exclude_databases=prev.exclude_databases, exclude_schemas=prev.exclude_schemas,
        exclude_tables=prev.exclude_tables, audit_log_path=prev.audit_log_path,
    )
    return client.query(sql, _policy_override=meta_pol, _bypass_cache=True).rows


def list_objects_impl(
    client: GuardedSnowflakeClient,
    kind: str = "tables",
    database: str | None = None,
    schema: str | None = None,
) -> list[str]:
    """List databases, schemas, tables, views, or native Snowflake semantic views."""
    norm_kind = normalize_object_kind(kind)
    db_clean = _validate_ident(database, "database") if database else None
    sch_clean = _validate_ident(schema, "schema") if schema else None
    if db_clean:
        check_multipart_exclusions(db_clean, client.policy)
    if sch_clean:
        check_multipart_exclusions(sch_clean, client.policy)
    if client._twin is not None:
        names = client._twin.list_objects(kind=norm_kind, database=db_clean, schema=sch_clean)
    else:
        db_eff = db_clean
        if sch_clean and not db_eff and client._profile and client._profile.database:
            db_eff = _validate_ident(client._profile.database, "database")
        if norm_kind == "database":
            sql = "SHOW DATABASES"
        elif norm_kind == "schema":
            sql = f"SHOW SCHEMAS IN DATABASE {db_clean}" if db_clean else "SHOW SCHEMAS"
        elif norm_kind == "table":
            if db_eff and sch_clean:
                sql = f"SHOW TABLES IN {db_eff}.{sch_clean}"
            elif sch_clean:
                sql = f"SHOW TABLES IN SCHEMA {sch_clean}"
            elif db_eff:
                sql = f"SHOW TABLES IN DATABASE {db_eff}"
            else:
                sql = "SHOW TABLES"
        elif norm_kind == "view":
            if db_eff and sch_clean:
                sql = f"SHOW VIEWS IN {db_eff}.{sch_clean}"
            elif sch_clean:
                sql = f"SHOW VIEWS IN SCHEMA {sch_clean}"
            elif db_eff:
                sql = f"SHOW VIEWS IN DATABASE {db_eff}"
            else:
                sql = "SHOW VIEWS"
        else:
            if db_eff and sch_clean:
                sql = f"SHOW TERSE SEMANTIC VIEWS IN SCHEMA {db_eff}.{sch_clean}"
            elif sch_clean:
                sql = f"SHOW TERSE SEMANTIC VIEWS IN SCHEMA {sch_clean}"
            elif db_eff:
                sql = f"SHOW TERSE SEMANTIC VIEWS IN DATABASE {db_eff}"
            else:
                sql = "SHOW TERSE SEMANTIC VIEWS"
        rows = _meta_query(client, sql)
        names = [str(r.get("name") or r.get("NAME") or "") for r in rows if r]
    excl_kind = norm_kind if norm_kind in {"database", "schema"} else "table"
    return [n for n in names if n and not client.policy.is_excluded(n, excl_kind)]


def describe_table_impl(client: GuardedSnowflakeClient, table_name: str) -> list[dict[str, Any]]:
    """Return table columns annotated with `pii_redacted` flags and optional comments."""
    safe_tbl = _validate_ident(table_name, "table")
    check_multipart_exclusions(safe_tbl, client.policy)
    if client._twin is not None:
        cols = client._twin.describe_table(safe_tbl)
    else:
        meta_rows = _meta_query(client, f"DESCRIBE TABLE {safe_tbl}")
        cols = []
        for r in meta_rows:
            low = {str(k).lower(): v for k, v in r.items()}
            col_entry: dict[str, Any] = {
                "name": str(low.get("name") or ""),
                "type": str(low.get("type") or ""),
                "nullable": str(low.get("null?") or "Y") == "Y",
            }
            comment = str(low.get("comment") or "").strip()
            if comment:
                cleaned = scrub_text_pii(comment) if client.policy.redact_pii else comment
                col_entry["comment"] = (cleaned[:57] + "...") if len(cleaned) > 60 else cleaned
            cols.append(col_entry)
    return [
        {**col, "pii_redacted": bool(client.policy.redact_pii and is_pii_column(col["name"]))}
        for col in cols
    ]


def describe_semantic_view_impl(client: GuardedSnowflakeClient, view_name: str) -> dict[str, Any]:
    """Describe a native Snowflake Semantic View via `DESCRIBE SEMANTIC VIEW` or local twin."""
    safe_sv = _validate_ident(view_name, "semantic_view")
    check_multipart_exclusions(safe_sv, client.policy)
    if client._twin is not None:
        rows = client._twin.describe_semantic_view(safe_sv)
    else:
        rows = _meta_query(client, f"DESCRIBE SEMANTIC VIEW {safe_sv}")
    entries: list[dict[str, Any]] = []
    for raw in rows:
        low = {str(k).lower(): v for k, v in raw.items()}
        obj_name = str(low.get("object_name") or low.get("name") or "")
        prop_val = str(low.get("property_value") or low.get("value") or "")
        if client.policy.redact_pii and prop_val:
            prop_val = scrub_text_pii(prop_val)
        entries.append(
            {
                "object_kind": str(low.get("object_kind") or ""),
                "object_name": obj_name,
                "property": str(low.get("property") or ""),
                "property_value": prop_val,
                "pii_redacted": bool(
                    client.policy.redact_pii
                    and (is_pii_column(obj_name) or is_pii_column(prop_val))
                ),
            }
        )
    return {"semantic_view": view_name, "entries": entries}


def rank_tables_by_search(
    table_map: dict[str, list[dict[str, Any]]],
    search: str | None,
    limit: int,
) -> dict[str, list[dict[str, Any]]]:
    """Rank and filter tables by keyword hits across table names (+3), columns (+1), and comments (+1)."""
    if not search or not search.strip():
        return dict(list(table_map.items())[:limit])
    raw_terms = [t for t in re.split(r"\W+", search.lower()) if len(t) >= 2 or any(ord(c) > 127 for c in t)]
    terms: list[str] = []
    for t in raw_terms:
        if t not in terms:
            terms.append(t)
        if t.isascii() and len(t) >= 4 and t.endswith("s") and t[:-1] not in terms:
            terms.append(t[:-1])
    if not terms:
        return {}
    scored: list[tuple[int, str]] = []
    for tbl, cols in table_map.items():
        parts = tbl.lower().split(".")
        short_low = parts[-1]
        qual_low = ".".join(parts[:-1])
        score = sum(3 for term in terms if term in short_low)
        if qual_low:
            score += sum(1 for term in terms if term in qual_low)
        col_hits = 0
        for col in cols:
            cname = str(col.get("name") or "").lower()
            ccomm = str(col.get("comment") or "").lower()
            if any(term in cname for term in terms):
                col_hits += 1
            if ccomm and any(term in ccomm for term in terms):
                col_hits += 1
        score += min(col_hits, 5)
        if score > 0:
            scored.append((-score, tbl))
    scored.sort()
    return {tbl: table_map[tbl] for _, tbl in scored[:limit]}
