"""Guarded Snowflake client unifying CVE-2026-15925 checks, TLS, SQL guard, redaction & Twin."""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from snowguard.config import ConnectionProfile, GuardPolicy, load_connections_toml
from snowguard.cve_tls import (
    configure_corporate_tls,
    ensure_sso_loopback_no_proxy,
    validate_tls_connect_kwargs,
    verify_connector_cve_2026_15925,
)
from snowguard.errors import SnowguardError
from snowguard.redact import dumps_strict_json, is_pii_column, redact_rows, rows_to_safe_csv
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
    """Safe-by-default Snowflake wrapper supporting live driver and `$0` offline Twin modes."""

    def __init__(
        self,
        *,
        profile: str | ConnectionProfile | None = None,
        connections_file: Path | None = None,
        policy: GuardPolicy | None = None,
        twin: bool | str | Path = False,
        prefer_sqlite_twin: bool = False,
    ) -> None:
        self.policy = policy or GuardPolicy()
        self._connections_file = connections_file
        self._profile: ConnectionProfile | None = None
        self._twin: OfflineTwinBackend | None = None
        self._sf_conn: Any = None
        self.backend_name = "uninitialized"

        if twin:
            data_dir = None if isinstance(twin, bool) else Path(twin)
            self._twin = OfflineTwinBackend(data_dir=data_dir, prefer_sqlite=prefer_sqlite_twin)
            self.backend_name = f"twin:{self._twin.engine}"
        elif isinstance(profile, ConnectionProfile):
            self._profile = profile
            self.backend_name = f"snowflake:{profile.name}"
        elif isinstance(profile, str):
            profiles = load_connections_toml(connections_file)
            if profile not in profiles:
                raise SnowguardError(
                    f"Profile {profile!r} not found in connections.toml (available: {sorted(profiles)})."
                )
            self._profile = profiles[profile]
            self.backend_name = f"snowflake:{profile}"
        else:
            raise SnowguardError("Provide either `profile=` or `twin=True` (or a Parquet/CSV directory).")

    def _connect_live(self) -> Any:
        if self._sf_conn is not None:
            return self._sf_conn
        assert self._profile is not None
        verify_connector_cve_2026_15925()
        kwargs = self._profile.to_connect_params()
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
        """Analyze, policy-check, execute, redact, and truncate a SQL query."""
        t0 = time.perf_counter()
        findings = analyze_sql(sql)
        safe_sql = enforce_sql_policy(
            sql,
            self.policy,
            backslash_escapes=self._twin is None,
        )

        if self._twin is not None:
            columns, raw_rows = self._twin.execute(safe_sql)
        else:
            columns, raw_rows = self._execute_live(safe_sql)

        limited, truncated = _truncate_rows(
            raw_rows, self.policy.max_rows, self.policy.max_result_bytes
        )
        redacted, redacted_cols = redact_rows(columns, limited, enabled=self.policy.redact_pii)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return QueryResult(
            columns=columns,
            rows=redacted,
            row_count=len(redacted),
            truncated=truncated,
            redacted_columns=redacted_cols,
            findings=findings,
            backend=self.backend_name,
            executed_sql=safe_sql,
            elapsed_ms=elapsed_ms,
        )

    def list_objects(
        self,
        kind: str = "tables",
        database: str | None = None,
        schema: str | None = None,
    ) -> list[str]:
        """List accessible objects after applying policy exclusion filters."""
        norm_kind = kind.lower().rstrip("s")
        if self._twin is not None:
            names = self._twin.list_objects(kind=norm_kind, database=database, schema=schema)
        else:
            stmt_map = {
                "database": "SHOW DATABASES",
                "schema": f"SHOW SCHEMAS IN DATABASE {database}" if database else "SHOW SCHEMAS",
                "table": (
                    f"SHOW TABLES IN {database}.{schema}"
                    if database and schema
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
        if self._twin is not None:
            cols = self._twin.describe_table(table_name)
        else:
            res = self.query(f"DESCRIBE TABLE {table_name}")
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
