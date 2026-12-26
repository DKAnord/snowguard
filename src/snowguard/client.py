"""Guarded Snowflake client unifying CVE-2026-15925 checks, TLS, SQL guard, redaction & Twin."""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from snowguard.config import ConnectionProfile, GuardPolicy, load_connections_toml
from snowguard.cve_tls import (
    configure_corporate_tls,
    ensure_sso_loopback_no_proxy,
    validate_tls_connect_kwargs,
    verify_connector_cve_2026_15925,
)
from snowguard.errors import SnowguardError, SnowguardPolicyError
from snowguard.inspector import (
    QueryCache,
    append_audit_log,
    build_schema_pack,
    explain_query_cost,
    export_twin_snapshot,
    validate_dotted_identifier,
)
from snowguard.redact import (
    dumps_strict_json,
    find_pii_tainted_projections,
    is_pii_column,
    redact_rows,
    rows_to_safe_csv,
)
from snowguard.sql_guard import SqlFinding, analyze_sql, enforce_sql_policy
from snowguard.twin import OfflineTwinBackend


@dataclass
class QueryResult:
    """Structured query result carrying policy metadata, static findings, and safe exporters."""

    columns: list[str]
    rows: list[dict[str, Any]]
    row_count: int
    truncated: bool
    redacted_columns: list[str]
    findings: list[SqlFinding]
    backend: str
    executed_sql: str
    elapsed_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "columns": self.columns,
            "rows": self.rows,
            "row_count": self.row_count,
            "truncated": self.truncated,
            "redacted_columns": self.redacted_columns,
            "findings": [f.to_dict() for f in self.findings],
            "backend": self.backend,
            "executed_sql": self.executed_sql,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }

    def to_json(self, *, indent: int | None = None) -> str:
        return dumps_strict_json(self.to_dict(), indent=indent)

    def to_safe_csv(self) -> str:
        return rows_to_safe_csv(self.columns, self.rows)

    def to_markdown_table(self) -> str:
        if not self.columns:
            return "_No columns returned._"
        header = "| " + " | ".join(self.columns) + " |"
        sep = "| " + " | ".join("---" for _ in self.columns) + " |"
        lines = [header, sep]
        for row in self.rows:
            vals = [str("" if row.get(c) is None else row.get(c)).replace("|", "\\|") for c in self.columns]
            lines.append("| " + " | ".join(vals) + " |")
        if self.truncated:
            lines.append(f"\n_Truncated to {self.row_count} row(s) by snowguard policy._")
        return "\n".join(lines)

    def to_arrow(self) -> Any:
        import pyarrow as pa

        if not self.rows:
            return pa.table({col: pa.array([], type=pa.null()) for col in self.columns})
        return pa.Table.from_pylist(self.rows)


def _truncate_rows(
    rows: list[dict[str, Any]],
    max_rows: int,
    max_result_bytes: int,
) -> tuple[list[dict[str, Any]], bool]:
    truncated = False
    limited = rows
    if max_rows > 0 and len(limited) > max_rows:
        limited = limited[:max_rows]
        truncated = True
    if max_result_bytes > 0 and limited:
        kept: list[dict[str, Any]] = []
        used = 0
        for row in limited:
            size = len(dumps_strict_json(row).encode("utf-8"))
            if kept and used + size > max_result_bytes:
                truncated = True
                break
            kept.append(row)
            used += size
        limited = kept
    return limited, truncated


class GuardedSnowflakeClient:
    """Safe-by-default Snowflake wrapper with live driver and local DuckDB/SQLite test modes."""

    def __init__(
        self,
        *,
        profile: str | ConnectionProfile | None = None,
        connections_file: Path | None = None,
        policy: GuardPolicy | None = None,
        twin: bool | str | Path = False,
        prefer_sqlite_twin: bool = False,
        cache_dir: Path | None = None,
        cache_ttl_seconds: int = 0,
        lazy_profile: bool = False,
    ) -> None:
        self.policy = policy or GuardPolicy()
        self._connections_file = connections_file
        self._profile: ConnectionProfile | None = None
        self._profile_name: str | None = None
        self._twin: OfflineTwinBackend | None = None
        self._sf_conn: Any = None
        self.cache_ttl_seconds = max(0, int(cache_ttl_seconds))
        self._cache: QueryCache | None = (
            QueryCache(Path(cache_dir) if cache_dir is not None else Path(".snowguard/cache"))
            if self.cache_ttl_seconds > 0
            else None
        )
        self.backend_name = "uninitialized"

        if twin:
            data_dir = None if isinstance(twin, bool) else Path(twin)
            self._twin = OfflineTwinBackend(data_dir=data_dir, prefer_sqlite=prefer_sqlite_twin)
            self.backend_name = f"twin:{self._twin.engine}"
        elif isinstance(profile, ConnectionProfile):
            self._profile = profile
            self.backend_name = f"snowflake:{profile.name}"
        elif isinstance(profile, str):
            self._profile_name = profile
            self.backend_name = f"snowflake:{profile}"
            if not lazy_profile:
                self._resolve_profile()
        else:
            raise SnowguardError("Provide either `profile=` or `twin=True` (or a Parquet/CSV directory).")

    def _resolve_profile(self) -> ConnectionProfile:
        if self._profile is not None:
            return self._profile
        assert self._profile_name is not None
        profiles = load_connections_toml(self._connections_file)
        if self._profile_name not in profiles:
            raise SnowguardError(
                f"Profile {self._profile_name!r} not found in connections.toml (available: {sorted(profiles)})."
            )
        self._profile = profiles[self._profile_name]
        return self._profile

    def _connect_live(self) -> Any:
        if self._sf_conn is not None:
            return self._sf_conn
        verify_connector_cve_2026_15925()
        kwargs = self._resolve_profile().to_connect_params()
        validate_tls_connect_kwargs(kwargs)
        configure_corporate_tls()
        if str(kwargs.get("authenticator", "")).lower() == "externalbrowser":
            ensure_sso_loopback_no_proxy()
        import snowflake.connector

        self._sf_conn = snowflake.connector.connect(**kwargs)
        return self._sf_conn

    def _execute_live(self, sql: str) -> tuple[list[str], list[dict[str, Any]]]:
        conn = self._connect_live()
        cur = conn.cursor()
        try:
            cur.execute(sql)
            fetch_arrow = getattr(cur, "fetch_arrow_all", None)
            if callable(fetch_arrow):
                try:
                    arrow_table = fetch_arrow()
                    if arrow_table is not None:
                        return list(arrow_table.column_names), arrow_table.to_pylist()
                except Exception:
                    pass
            columns = [str(col[0]) for col in (cur.description or [])]
            raw_rows = cur.fetchall()
            rows = [
                dict(r) if isinstance(r, dict) else dict(zip(columns, r, strict=False))
                for r in raw_rows
            ]
            return columns, rows
        finally:
            cur.close()

    def query(self, sql: str) -> QueryResult:
        """Analyze, policy-check, execute (with optional TTL cache), redact, and truncate a SQL query."""
        t0 = time.perf_counter()
        findings = analyze_sql(sql)
        safe_sql = enforce_sql_policy(sql, self.policy)
        tainted_idx, tainted_aliases = find_pii_tainted_projections(safe_sql)
        cache_key = [
            self.backend_name,
            safe_sql,
            self.policy.redact_pii,
            self.policy.max_rows,
            self.policy.max_result_bytes,
            sorted(tainted_idx),
        ]
        if self._cache is not None:
            cached = self._cache.get(cache_key, self.cache_ttl_seconds)
            if cached is not None:
                res_cached = QueryResult(
                    columns=list(cached["columns"]),
                    rows=list(cached["rows"]),
                    row_count=int(cached["row_count"]),
                    truncated=bool(cached["truncated"]),
                    redacted_columns=list(cached["redacted_columns"]),
                    findings=[SqlFinding(**f) for f in cached.get("findings", [])],
                    backend=f"{cached['backend']}:cache",
                    executed_sql=str(cached["executed_sql"]),
                    elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                )
                self._audit(safe_sql, res_cached)
                return res_cached

        columns, raw_rows = (
            self._twin.execute(safe_sql) if self._twin is not None else self._execute_live(safe_sql)
        )
        limited, truncated = _truncate_rows(
            raw_rows, self.policy.max_rows, self.policy.max_result_bytes
        )
        redacted, redacted_cols = redact_rows(
            columns,
            limited,
            enabled=self.policy.redact_pii,
            tainted_indices=tainted_idx,
            tainted_aliases=tainted_aliases,
        )
        result = QueryResult(
            columns=columns,
            rows=redacted,
            row_count=len(redacted),
            truncated=truncated,
            redacted_columns=redacted_cols,
            findings=findings,
            backend=self.backend_name,
            executed_sql=safe_sql,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        )
        if self._cache is not None:
            self._cache.put(cache_key, result.to_dict())
        self._audit(safe_sql, result)
        return result

    def _audit(self, sql: str, res: QueryResult) -> None:
        append_audit_log(
            self.policy.audit_log_path,
            {
                "timestamp_utc": datetime.now(UTC).isoformat(),
                "backend": res.backend,
                "sql_sha256": hashlib.sha256(sql.encode("utf-8")).hexdigest(),
                "row_count": res.row_count,
                "truncated": res.truncated,
                "redacted_columns": res.redacted_columns,
                "elapsed_ms": round(res.elapsed_ms, 2),
            },
        )

    def schema_pack(
        self,
        *,
        tables: list[str] | None = None,
        database: str | None = None,
        schema: str | None = None,
        max_tables: int = 25,
    ) -> dict[str, Any]:
        """Return a token-lean 1-shot Markdown schema digest with PII and staging tags."""
        return build_schema_pack(
            self, tables=tables, database=database, schema=schema, max_tables=max_tables
        )

    def explain(
        self,
        sql: str,
        *,
        max_bytes_assigned: int = 10_000_000_000,
        warn_partition_ratio: float = 0.8,
        min_partitions_for_ratio_warn: int = 10,
    ) -> dict[str, Any]:
        """Run zero-execution compile-time cost preflight (`EXPLAIN USING JSON` or Twin)."""
        return explain_query_cost(
            self,
            sql,
            max_bytes_assigned=max_bytes_assigned,
            warn_partition_ratio=warn_partition_ratio,
            min_partitions_for_ratio_warn=min_partitions_for_ratio_warn,
        )

    def snapshot(
        self,
        target_or_sql: str,
        out_dir: Path | str,
        *,
        name: str | None = None,
        fmt: str = "auto",
        max_rows: int = 5_000,
    ) -> dict[str, Any]:
        """Export a bounded, PII-redacted dataset to a local Parquet/CSV twin directory."""
        return export_twin_snapshot(
            self, target_or_sql, Path(out_dir), name=name, fmt=fmt, max_rows=max_rows
        )

    def list_objects(
        self,
        kind: str = "tables",
        database: str | None = None,
        schema: str | None = None,
    ) -> list[str]:
        """List accessible objects after identifier validation and exclusion filtering."""
        norm_kind = kind.lower().rstrip("s")
        db_clean = validate_dotted_identifier(database, "database") if database else None
        sch_clean = validate_dotted_identifier(schema, "schema") if schema else None
        if self._twin is not None:
            names = self._twin.list_objects(kind=norm_kind, database=db_clean, schema=sch_clean)
        else:
            stmt_map = {
                "database": "SHOW DATABASES",
                "schema": f"SHOW SCHEMAS IN DATABASE {db_clean}" if db_clean else "SHOW SCHEMAS",
                "table": (
                    f"SHOW TABLES IN {db_clean}.{sch_clean}"
                    if db_clean and sch_clean
                    else "SHOW TABLES"
                ),
            }
            if norm_kind not in stmt_map:
                raise SnowguardError(f"Unsupported object kind: {kind!r}")
            res = self.query(stmt_map[norm_kind])
            names = [str(r.get("name") or r.get("NAME") or "") for r in res.rows if r]
        return [n for n in names if n and not self.policy.is_excluded(n, norm_kind)]

    def describe_table(self, table_name: str) -> list[dict[str, Any]]:
        """Return table columns annotated with `pii_redacted` flags."""
        safe_tbl = validate_dotted_identifier(table_name, "table")
        parts = [p.strip('"') for p in safe_tbl.split(".")]
        if len(parts) == 3:
            checks = [("database", parts[0]), ("schema", parts[1]), ("table", parts[2])]
        elif len(parts) == 2:
            checks = [("schema", parts[0]), ("table", parts[1])]
        else:
            checks = [("table", parts[0])]
        for kind, part in checks:
            if self.policy.is_excluded(part, kind):
                raise SnowguardPolicyError(f"Access to excluded {kind} '{part}' is blocked by policy.")
        if self._twin is not None:
            cols = self._twin.describe_table(safe_tbl)
        else:
            res = self.query(f"DESCRIBE TABLE {safe_tbl}")
            cols = [
                {
                    "name": str(r.get("name") or r.get("NAME") or ""),
                    "type": str(r.get("type") or r.get("TYPE") or ""),
                    "nullable": str(r.get("null?") or r.get("NULL?") or "Y") == "Y",
                }
                for r in res.rows
            ]
        return [
            {**col, "pii_redacted": bool(self.policy.redact_pii and is_pii_column(col["name"]))}
            for col in cols
        ]

    def close(self) -> None:
        if self._twin is not None:
            self._twin.close()
        if self._sf_conn is not None:
            self._sf_conn.close()
            self._sf_conn = None

    def __enter__(self) -> GuardedSnowflakeClient:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()
