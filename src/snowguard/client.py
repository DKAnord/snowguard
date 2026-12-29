"""Guarded Snowflake client unifying CVE-2026-15925 checks, TLS, SQL guard, redaction & Twin."""

from __future__ import annotations

import hashlib
import math
import threading
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from snowguard.audit import (
    append_sql_limit,
    record_audit_event,
    strip_sql_semicolons,
    truncate_rows_with_completeness,
)
from snowguard.config import (
    ConnectionProfile,
    GuardPolicy,
    load_connections_toml,
    resolve_default_profile_name,
)
from snowguard.cve_tls import configure_corporate_tls
from snowguard.errors import SnowguardError
from snowguard.inspector import build_schema_pack, explain_query_cost
from snowguard.preflight import PreflightBudget, PreflightReport, run_client_preflight
from snowguard.redact import (
    find_pii_tainted_projections,
    redact_rows,
    scrub_text_pii,
)
from snowguard.semantic import (
    describe_semantic_view_impl,
    describe_table_impl,
    list_objects_impl,
)
from snowguard.session import (
    connect_and_verify_live,
    execute_live_bounded,
    verify_live_session_sql,
)
from snowguard.sql_guard import SqlFinding, analyze_sql, enforce_sql_policy
from snowguard.sql_lexer import has_top_level_keyword, tokenize_sql
from snowguard.storage import (
    QueryCache,
    export_twin_snapshot,
)
from snowguard.storage import (
    QueryResult as QueryResult,
)
from snowguard.twin import OfflineTwinBackend


class GuardedSnowflakeClient:
    """Snowflake wrapper enforcing TLS checks, SQL policy, PII redaction, and local test modes."""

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
        if twin and (profile is not None or connections_file is not None):
            raise SnowguardError(
                "Ambiguous target: do not combine local `twin` mode with live `profile` or `connections_file`."
            )
        self.policy = policy or GuardPolicy()
        self._connections_file = connections_file
        self._profile: ConnectionProfile | None = None
        self._profile_name: str | None = None
        self._twin: OfflineTwinBackend | None = None
        self._sf_conn: Any = None
        self._conn_lock = threading.RLock()
        self.tls_status: tuple[bool, str] | None = None
        self.cache_ttl_seconds = max(0, int(cache_ttl_seconds))
        self._cache: QueryCache | None = (
            QueryCache(Path(cache_dir) if cache_dir is not None else Path(".snowguard/cache"))
            if self.cache_ttl_seconds > 0
            else None
        )
        self.backend_name = "uninitialized"

        if not twin and profile is None:
            env_prof = resolve_default_profile_name(connections_file)
            if env_prof:
                profile = env_prof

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

    def _identity_label(self) -> str:
        if self._twin is not None:
            return "local_twin"
        if self._profile is not None:
            return f"{self._profile.account}/{self._profile.user}/{self._profile.role or 'DEFAULT'}"
        return f"profile:{self._profile_name or 'unresolved'}"

    def _connect_live(self) -> Any:
        with self._conn_lock:
            if self._sf_conn is not None:
                return self._sf_conn
            self._sf_conn, self.tls_status = connect_and_verify_live(
                self._resolve_profile(),
                tls_configurator=configure_corporate_tls,
            )
            return self._sf_conn

    def verify_live_session(self) -> dict[str, Any]:
        """Connect to live Snowflake and verify account, user, role, warehouse & secondary roles."""
        if self._twin is not None:
            raise SnowguardError("verify_live_session is only available for live Snowflake profiles.")
        conn = self._connect_live()
        return verify_live_session_sql(conn, self._resolve_profile())

    def _execute_live(
        self,
        sql: str,
        *,
        params: Sequence[Any] | None = None,
        max_fetch_rows: int | None = None,
    ) -> tuple[list[str], list[dict[str, Any]]]:
        cols, rows, _ = self._execute_live_with_qid(
            sql, params=params, max_fetch_rows=max_fetch_rows
        )
        return cols, rows

    def _execute_live_with_qid(
        self,
        sql: str,
        *,
        params: Sequence[Any] | None = None,
        max_fetch_rows: int | None = None,
    ) -> tuple[list[str], list[dict[str, Any]], str | None]:
        return execute_live_bounded(
            self._connect_live(),
            sql,
            params=params,
            max_fetch_rows=max_fetch_rows,
        )

    def _cache_scope(self) -> list[Any]:
        if self._twin is not None:
            return ["twin", self._twin.engine, self._twin.fingerprint]
        prof = self._resolve_profile()
        return [
            "snowflake", prof.account.lower(), prof.user.lower(),
            (prof.role or "").upper(), (prof.warehouse or "").upper(),
            (prof.database or "").upper(), (prof.schema or "").upper(),
            (prof.authenticator or "").lower(), str(prof.private_key_path or ""),
            str(prof.token_file_path or ""), str(self._connections_file or ""),
        ]

    def query(
        self,
        sql: str,
        params: Sequence[Any] | None = None,
        *,
        _policy_override: GuardPolicy | None = None,
        _bypass_cache: bool = False,
    ) -> QueryResult:
        """Analyze, policy-check, execute (with optional scoped TTL cache), redact, and truncate SQL."""
        t0 = time.perf_counter()
        active_policy = _policy_override or self.policy
        raw_hash = hashlib.sha256(sql.encode("utf-8")).hexdigest()
        findings = analyze_sql(sql)
        try:
            safe_sql = enforce_sql_policy(sql, active_policy)
        except SnowguardError as exc:
            self._audit_err(active_policy.audit_log_path, "policy_rejected", "rejected", raw_hash, exc, t0)
            raise

        stmt_tokens = tokenize_sql(sql)
        first_kw = stmt_tokens[0].upper if stmt_tokens else ""
        has_lim = has_top_level_keyword(stmt_tokens, frozenset({"LIMIT", "FETCH"}))
        pol_lim = active_policy.max_rows > 0 and first_kw in {"SELECT", "WITH"} and not has_lim
        user_limited = (not pol_lim) and has_lim
        probe_sql = (
            append_sql_limit(strip_sql_semicolons(sql), active_policy.max_rows + 1)
            if pol_lim
            else safe_sql
        )
        fetch_cap = (active_policy.max_rows + 1) if active_policy.max_rows > 0 else None
        sql_hash = hashlib.sha256(safe_sql.encode("utf-8")).hexdigest()
        display_sql = scrub_text_pii(safe_sql) if active_policy.redact_pii else safe_sql

        tainted_idx, tainted_aliases = find_pii_tainted_projections(safe_sql)
        # A cached response must never replace a requested mutation.
        use_cache = (
            not _bypass_cache and self._cache is not None and active_policy.redact_pii
            and active_policy.read_only and not active_policy.allow_write
            # Non-JSON bind types lose type or value in the display serializer.
            and all(
                p is None or type(p) in (str, bool, int)
                or (type(p) is float and math.isfinite(p))
                for p in (params or ())
            )
        )
        cache_key: list[Any] = []
        if use_cache:
            assert self._cache is not None
            cache_key = [
                self._cache_scope(), safe_sql, user_limited, list(params or ()),
                active_policy.max_rows, active_policy.max_result_bytes,
                list(active_policy.exclude_databases), list(active_policy.exclude_schemas),
                list(active_policy.exclude_tables), sorted(tainted_idx), sorted(tainted_aliases),
            ]
            cached = self._cache.get(cache_key, self.cache_ttl_seconds)
            if cached is not None:
                comp = str(cached.get("completeness") or ("truncated_rows" if cached["truncated"] else "complete"))
                res_cached = QueryResult(
                    columns=list(cached["columns"]), rows=list(cached["rows"]),
                    row_count=int(cached["row_count"]), truncated=bool(cached["truncated"]),
                    redacted_columns=list(cached["redacted_columns"]),
                    findings=[SqlFinding(**f) for f in cached.get("findings", [])],
                    backend=f"{cached['backend']}:cache", executed_sql=display_sql,
                    elapsed_ms=(time.perf_counter() - t0) * 1000.0, completeness=comp,
                    sql_sha256=str(cached.get("sql_sha256") or sql_hash), query_id=cached.get("query_id"),
                )
                self._audit_query("cache_hit", res_cached, active_policy.audit_log_path)
                return res_cached

        try:
            if self._twin is not None:
                columns, raw_rows = self._twin.execute(probe_sql, params=params, max_fetch_rows=fetch_cap)
                query_id: str | None = None
            else:
                columns, raw_rows, query_id = self._execute_live_with_qid(probe_sql, params=params, max_fetch_rows=fetch_cap)
        except Exception as exc:
            self._audit_err(active_policy.audit_log_path, "query_error", "error", sql_hash, exc, t0)
            raise

        limited, truncated, completeness = truncate_rows_with_completeness(
            raw_rows, max_rows=active_policy.max_rows,
            max_result_bytes=active_policy.max_result_bytes, user_limited=user_limited,
        )
        redacted, redacted_cols = redact_rows(
            columns, limited, enabled=active_policy.redact_pii,
            tainted_indices=tainted_idx, tainted_aliases=tainted_aliases,
        )
        result = QueryResult(
            columns=columns, rows=redacted, row_count=len(redacted), truncated=truncated,
            redacted_columns=redacted_cols, findings=findings, backend=self.backend_name,
            executed_sql=display_sql, elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            completeness=completeness, sql_sha256=sql_hash, query_id=query_id,
        )
        if use_cache:
            assert self._cache is not None
            self._cache.put(cache_key, result.to_dict())
        self._audit_query("query", result, active_policy.audit_log_path)
        return result

    def _audit_err(self, audit_path: Path | None, event: str, status: str, sql_hash: str, exc: Exception, t0: float) -> None:
        record_audit_event(
            audit_path, event=event, status=status, backend=self.backend_name,
            identity=self._identity_label(), sql_sha256=sql_hash,
            error_type=type(exc).__name__, elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        )

    def _audit_query(self, event: str, res: QueryResult, audit_path: Path | None) -> None:
        record_audit_event(
            audit_path, event=event, status="ok", backend=res.backend,
            identity=self._identity_label(), sql_sha256=res.sql_sha256, query_id=res.query_id,
            row_count=res.row_count, truncated=res.truncated, completeness=res.completeness,
            redacted_columns=res.redacted_columns, elapsed_ms=res.elapsed_ms,
        )

    def schema_pack(
        self,
        *,
        tables: list[str] | None = None,
        database: str | None = None,
        schema: str | None = None,
        max_tables: int = 25,
        search: str | None = None,
    ) -> dict[str, Any]:
        """Return a compact Markdown schema digest with PII, staging, and search ranking."""
        return build_schema_pack(
            self,
            tables=tables,
            database=database,
            schema=schema,
            max_tables=max_tables,
            search=search,
        )

    def explain(
        self,
        sql: str,
        *,
        max_bytes_assigned: int = 10_000_000_000,
        warn_partition_ratio: float = 0.8,
        min_partitions_for_ratio_warn: int = 10,
    ) -> dict[str, Any]:
        """Run compile-time cost preflight (`EXPLAIN USING JSON` or Twin)."""
        return explain_query_cost(
            self,
            sql,
            max_bytes_assigned=max_bytes_assigned,
            warn_partition_ratio=warn_partition_ratio,
            min_partitions_for_ratio_warn=min_partitions_for_ratio_warn,
        )

    def preflight(
        self,
        sql: str,
        params: Sequence[Any] | None = None,
        *,
        budget: PreflightBudget | None = None,
        catalog: Mapping[str, Any] | None = None,
    ) -> PreflightReport:
        """Run zero-scan 2D warehouse scan & client Wire/Arrow/Pandas RAM preflight."""
        return run_client_preflight(self, sql, params=params, budget=budget, catalog=catalog)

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
        """List accessible objects (databases, schemas, tables, views, or semantic_views)."""
        return list_objects_impl(self, kind=kind, database=database, schema=schema)

    def describe_table(self, table_name: str) -> list[dict[str, Any]]:
        """Return table columns annotated with `pii_redacted` flags and optional comments."""
        return describe_table_impl(self, table_name)

    def describe_semantic_view(self, view_name: str) -> dict[str, Any]:
        """Describe a native Snowflake Semantic View via `DESCRIBE SEMANTIC VIEW` or local twin."""
        return describe_semantic_view_impl(self, view_name)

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
