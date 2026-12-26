"""Zero-scan 2D Snowflake warehouse scan & client Wire/Arrow/Pandas RAM preflight estimator."""

from __future__ import annotations

import hashlib
import math
import time
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from typing import TYPE_CHECKING, Any

from snowguard.audit import record_audit_event
from snowguard.config import GuardPolicy
from snowguard.errors import SnowguardError, SnowguardPolicyError
from snowguard.preflight_dag import normalize_explain_plan, propagate_plan_dag
from snowguard.preflight_schema import (
    ColumnLoadSpec,
    infer_columns_from_plan_and_catalog,
    summarize_schema_load,
)
from snowguard.preflight_twin import (
    PlaceholderAnalysis,
    analyze_preflight_params,
    collect_live_signals,
    collect_twin_signals,
    extract_sql_base_tables,
)
from snowguard.redact import dumps_strict_json, find_pii_tainted_projections
from snowguard.sql_guard import SqlFinding, analyze_sql, enforce_sql_policy
from snowguard.sql_lexer import has_top_level_keyword, tokenize_sql

if TYPE_CHECKING:
    from snowguard.client import GuardedSnowflakeClient

WAREHOUSE_CREDITS_PER_HOUR: Mapping[str, int] = {
    "XSMALL": 1, "SMALL": 2, "MEDIUM": 4, "LARGE": 8,
    "XLARGE": 16, "2XLARGE": 32, "3XLARGE": 64, "4XLARGE": 128,
}
BYTES_PER_MB = 1_000_000.0


def _require_pos_float(name: str, val: Any) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float, str)):
        raise SnowguardError(f"Invalid {name}: expected a positive finite number.")
    try:
        num = float(val)
    except ValueError:
        raise SnowguardError(f"Invalid {name}: expected a positive finite number.") from None
    if not math.isfinite(num) or num <= 0.0:
        raise SnowguardError(f"Invalid {name}: must be a positive finite number.")
    return num


def _require_pos_int(name: str, val: Any) -> int:
    if isinstance(val, bool) or not isinstance(val, (int, float, str)) or (isinstance(val, float) and (not math.isfinite(val) or not val.is_integer())):
        raise SnowguardError(f"Invalid {name}: expected a positive integer.")
    try:
        num = int(val)
    except ValueError:
        raise SnowguardError(f"Invalid {name}: expected a positive integer.") from None
    if num <= 0:
        raise SnowguardError(f"Invalid {name}: must be > 0.")
    return num


@dataclass(frozen=True)
class PreflightBudget:
    """Configurable 2D preflight thresholds for Warehouse Scan and Client Wire/Arrow/Pandas RAM."""

    max_scan_mb: float = 500.0
    max_client_rows: int = 250_000
    max_client_ram_mb: float = 256.0
    max_credits: float = 0.25
    warehouse_size: str = "XSMALL"
    credit_price_usd: float = 3.0
    vpn_mbps: float = 200.0
    warehouse_cold_wake: bool = True
    block_cartesian: bool = True
    block_unbounded_dump: bool = True

    def validate(self) -> PreflightBudget:
        if str(self.warehouse_size or "").strip().upper().replace("-", "") not in WAREHOUSE_CREDITS_PER_HOUR:
            raise SnowguardError(f"Unsupported warehouse_size: {self.warehouse_size!r}.")
        for k, v in (("max_scan_mb", self.max_scan_mb), ("max_client_ram_mb", self.max_client_ram_mb), ("max_credits", self.max_credits), ("credit_price_usd", self.credit_price_usd), ("vpn_mbps", self.vpn_mbps)):
            _require_pos_float(k, v)
        _require_pos_int("max_client_rows", self.max_client_rows)
        return self

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> PreflightBudget:
        """Build and validate a `PreflightBudget` from untrusted CLI or MCP arguments."""
        return cls(
            max_scan_mb=_require_pos_float("max_scan_mb", data.get("max_scan_mb", 500.0)),
            max_client_rows=_require_pos_int("max_client_rows", data.get("max_client_rows", 250_000)),
            max_client_ram_mb=_require_pos_float("max_client_ram_mb", data.get("max_client_ram_mb", 256.0)),
            max_credits=_require_pos_float("max_credits", data.get("max_credits", 0.25)),
            warehouse_size=str(data.get("warehouse_size") or "XSMALL").strip().upper().replace("-", ""),
            credit_price_usd=_require_pos_float("credit_price_usd", data.get("credit_price_usd", 3.0)),
            vpn_mbps=_require_pos_float("vpn_mbps", data.get("vpn_mbps", 200.0)),
            warehouse_cold_wake=bool(data.get("warehouse_cold_wake", True)),
            block_cartesian=bool(data.get("block_cartesian", True)),
            block_unbounded_dump=bool(data.get("block_unbounded_dump", True)),
        ).validate()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class PreflightReport:
    """SQL-free 2D Warehouse Scan & Client Wire/Arrow/Pandas RAM preflight report (Finding 05)."""

    backend: str
    severity: str
    blocked: bool
    sql_sha256: str
    elapsed_ms: float
    budget: dict[str, Any]
    warehouse_load: dict[str, Any]
    client_load: dict[str, Any]
    dag: dict[str, Any]
    findings: list[dict[str, Any]]
    static_findings: list[dict[str, Any]]
    headsup_lines: list[str]

    def to_dict(self) -> dict[str, Any]:
        """Serialize preflight metadata using `sql_sha256` (never raw `sql` or `executed_sql`)."""
        return {
            "backend": self.backend, "severity": self.severity, "blocked": self.blocked,
            "sql_sha256": self.sql_sha256, "elapsed_ms": round(self.elapsed_ms, 2), "budget": self.budget,
            "warehouse_load": self.warehouse_load, "client_load": self.client_load, "dag": self.dag,
            "findings": self.findings, "static_findings": self.static_findings, "headsup_lines": self.headsup_lines,
        }

    def to_json(self, *, indent: int | None = 2) -> str:
        return dumps_strict_json(self.to_dict(), indent=indent)

    def to_markdown(self) -> str:
        head = [f"### Snowguard Preflight (`{self.severity}`, backend=`{self.backend}`)"]
        body = [f"- `{line}`" for line in self.headsup_lines]
        bullets = [f"- **[{f['severity']}] {f['rule']}** ({f['dimension']} / {f['target']}): {f['message']}" for f in self.findings]
        return "\n".join([*head, *body, *bullets])

    def __getitem__(self, key: str) -> Any:
        return self.to_dict()[key]

    def get(self, key: str, default: Any = None) -> Any:
        return self.to_dict().get(key, default)


def _inspect_sql_signals(
    sql: str, static_findings: Sequence[SqlFinding], ph: PlaceholderAnalysis
) -> dict[str, Any]:
    tokens = tokenize_sql(sql)
    tables = extract_sql_base_tables(tokens)
    has_where = any(t.kind == "IDENT" and t.upper == "WHERE" for t in tokens)
    has_join = any(t.kind == "IDENT" and t.upper in {"JOIN", "UNION"} for t in tokens)
    comma_cart = len(tables) >= 2 and not has_where and not has_join
    nonsarg = [f.title.split(" in ")[0] for f in static_findings if f.rule_id == "SG001"]
    for i, tok in enumerate(tokens):
        if tok.kind == "IDENT" and tok.upper in {"LIKE", "ILIKE"} and i + 1 < len(tokens) and tokens[i + 1].kind == "STRING" and tokens[i + 1].text.startswith("'%"):
            nonsarg.append("LIKE '%...'")
    sql_lim = ph.bound_limit_override
    if sql_lim is None:
        depth = 0
        for i, tok in enumerate(tokens):
            if tok.kind == "LPAREN":
                depth += 1
            elif tok.kind == "RPAREN":
                depth = max(0, depth - 1)
            elif depth == 0 and tok.kind == "IDENT" and tok.upper == "LIMIT" and i + 1 < len(tokens) and tokens[i + 1].kind == "NUMBER" and tokens[i + 1].text.isdigit():
                sql_lim = int(tokens[i + 1].text)
    return {
        "select_star": any(f.rule_id == "SG002" for f in static_findings),
        "cross_join_syntax": comma_cart or any(f.rule_id == "SG003" and "Staging" not in f.title for f in static_findings),
        "nonsargable_exprs": sorted(set(nonsarg)),
        "has_group_by": has_top_level_keyword(tokens, frozenset({"GROUP"})),
        "sql_limit": sql_lim,
    }


def evaluate_preflight(
    *, sql: str, plan: Any, columns: Sequence[ColumnLoadSpec] | None = None,
    catalog: Mapping[str, Any] | None = None, params: Sequence[Any] | None = None,
    budget: PreflightBudget | None = None, backend: str = "offline",
    redact_pii: bool = True, elapsed_ms: float = 0.0,
) -> PreflightReport:
    """Compute 2D Warehouse Scan + Client Wire/Arrow/Pandas RAM preflight report."""
    cfg = (budget or PreflightBudget()).validate()
    wh_key = cfg.warehouse_size.strip().upper().replace("-", "")
    cph = WAREHOUSE_CREDITS_PER_HOUR[wh_key]
    sql_hash = hashlib.sha256(sql.encode("utf-8")).hexdigest()
    ph = analyze_preflight_params(sql, params)
    static_findings = analyze_sql(sql)
    smells = _inspect_sql_signals(sql, static_findings, ph)
    norm_plan = normalize_explain_plan(plan)
    dag = propagate_plan_dag(norm_plan, catalog, sql_limit=smells["sql_limit"])
    resolved_cols = list(columns) if columns is not None else infer_columns_from_plan_and_catalog(norm_plan["Operations"], catalog, redact_pii=redact_pii)
    t_idx, t_alias = find_pii_tainted_projections(sql)
    schema_sum = summarize_schema_load(resolved_cols, tainted_indices=t_idx, tainted_aliases=t_alias)

    gs = dag["global_stats"]
    scan_bytes = int(gs["bytes_assigned"])
    scan_mb = round(scan_bytes / BYTES_PER_MB, 4)
    est_exec_s = round(0.15 + (scan_mb / (125.0 * cph)), 4) if scan_bytes > 0 else 0.05
    query_credits = round((cph * est_exec_s) / 3600.0, 6)
    wake_s = max(60.0, est_exec_s) if (cfg.warehouse_cold_wake and scan_bytes > 0) else est_exec_s
    wake_credits = round((cph * wake_s) / 3600.0, 6) if scan_bytes > 0 else 0.0

    rr = dag["result_rows"]
    min_rows, exp_rows, max_rows = int(rr["min_rows"]), int(rr["expected_rows"]), int(rr["max_rows"])
    wire_bpr, arrow_bpr, pandas_bpr = int(schema_sum["wire_bytes_per_row"]), int(schema_sum["arrow_bytes_per_row"]), int(schema_sum["pandas_bytes_per_row"])
    wire_mb_exp, wire_mb_max = round((exp_rows * wire_bpr) / BYTES_PER_MB, 4), round((max_rows * wire_bpr) / BYTES_PER_MB, 4)
    arrow_mb_exp, arrow_mb_max = round((exp_rows * arrow_bpr) / BYTES_PER_MB, 4), round((max_rows * arrow_bpr) / BYTES_PER_MB, 4)
    pandas_mb_exp, pandas_mb_max = round((exp_rows * pandas_bpr) / BYTES_PER_MB, 4), round((max_rows * pandas_bpr) / BYTES_PER_MB, 4)
    vpn_mbs = cfg.vpn_mbps / 8.0
    vpn_sec_exp, vpn_sec_max = round(wire_mb_exp / vpn_mbs, 3), round(wire_mb_max / vpn_mbs, 3)

    findings: list[dict[str, Any]] = []

    def add(rule: str, sev: str, dim: str, target: str, msg: str, rec: str) -> None:
        findings.append({"rule": rule, "severity": sev, "dimension": dim, "target": target, "message": msg, "recommendation": rec})

    if dag["has_cartesian"] or smells["cross_join_syntax"]:
        add("PF-CARTESIAN", "RED" if cfg.block_cartesian else "AMBER", "WAREHOUSE", "Join", f"Unfiltered Cartesian join multiplies rows to {exp_rows:,} expected ({max_rows:,} worst-case).", "Add an explicit equality ON join key or pre-aggregate inputs before joining.")
    if pandas_mb_exp > cfg.max_client_ram_mb:
        add("PF-CLIENT-RAM", "RED", "CLIENT", "Pandas RAM", f"Estimated client Pandas RAM {pandas_mb_exp:,.2f} MB ({exp_rows:,} rows x {pandas_bpr} B/row) exceeds budget {cfg.max_client_ram_mb:,.1f} MB.", "Push GROUP BY / WHERE / LIMIT into Snowflake or stream Arrow batches.")
    elif pandas_mb_exp >= 0.25 * cfg.max_client_ram_mb or pandas_mb_max > cfg.max_client_ram_mb:
        add("PF-CLIENT-RAM", "AMBER", "CLIENT", "Pandas RAM", f"Client RAM estimate {pandas_mb_exp:,.2f} MB (worst-case {pandas_mb_max:,.2f} MB) approaches budget {cfg.max_client_ram_mb:,.1f} MB.", "Project only needed columns or add a protective LIMIT.")
    if exp_rows > cfg.max_client_rows:
        add("PF-CLIENT-ROWS", "RED", "CLIENT", "Result Rows", f"Estimated {exp_rows:,} returned rows exceed max_client_rows={cfg.max_client_rows:,}.", "Aggregate in Snowflake (GROUP BY) or cap results with LIMIT.")
    elif exp_rows >= 0.25 * cfg.max_client_rows:
        add("PF-CLIENT-ROWS", "AMBER", "CLIENT", "Result Rows", f"Estimated {exp_rows:,} returned rows exceed 25% of max_client_rows={cfg.max_client_rows:,}.", "Verify downstream consumer requires detail-grain rows.")
    if scan_mb > cfg.max_scan_mb:
        add("PF-SCAN-BYTES", "RED", "WAREHOUSE", "TableScan", f"Compressed warehouse scan {scan_mb:,.2f} MB ({gs['partitions_assigned']}/{gs['partitions_total']} partitions) exceeds max_scan_mb={cfg.max_scan_mb:,.1f} MB.", "Filter on clustering/date partition columns with sargable range predicates.")
    elif scan_mb >= 0.25 * cfg.max_scan_mb:
        add("PF-SCAN-BYTES", "AMBER", "WAREHOUSE", "TableScan", f"Compressed warehouse scan {scan_mb:,.2f} MB ({gs['partitions_assigned']}/{gs['partitions_total']} partitions) exceeds 25% of scan budget.", "Check partition pruning ratio on large base tables.")
    eff_credits = max(query_credits, wake_credits)
    if eff_credits > cfg.max_credits:
        add("PF-CREDITS", "RED", "WAREHOUSE", wh_key, f"Estimated billable credits {eff_credits:.4f} (${eff_credits * cfg.credit_price_usd:.2f}) exceed max_credits={cfg.max_credits:.4f}.", "Batch queries into one session or run on a smaller warehouse size.")
    unbounded = not dag["has_aggregate"] and not dag["has_limit"] and exp_rows > 1_000
    if smells["select_star"]:
        sev = "RED" if (cfg.block_unbounded_dump and unbounded and exp_rows > cfg.max_client_rows) else "AMBER"
        add("PF-SELECT-STAR", sev, "CLIENT", "Projection", f"SELECT * projects all {schema_sum['column_count']} columns ({pandas_bpr} Pandas B/row), defeating columnar pruning.", "List explicit required columns instead of SELECT *.")
    elif cfg.block_unbounded_dump and unbounded and exp_rows > cfg.max_client_rows:
        add("PF-UNBOUNDED-SELECT", "RED", "CLIENT", "Result", f"Unbounded detail query without GROUP BY or LIMIT streams ~{exp_rows:,} rows to the client.", "Add GROUP BY aggregation or an explicit LIMIT guard.")
    if smells["nonsargable_exprs"]:
        ns = ", ".join(smells["nonsargable_exprs"])
        add("PF-NONSARGABLE", "AMBER", "WAREHOUSE", ns, f"Non-sargable predicate(s) ({ns}) block micro-partition pruning.", "Rewrite function-wrapped column filters into direct >= / < range bounds.")
    if schema_sum["semi_structured_columns"]:
        sc = ", ".join(schema_sum["semi_structured_columns"])
        add("PF-VARIANT-MEGA", "AMBER", "CLIENT", sc, f"Semi-structured column(s) ({sc}) inflate client RAM (~640 Pandas B/row each).", "Extract typed scalar sub-paths in SQL instead of pulling raw VARIANT blobs.")
    if schema_sum["duplicate_columns"]:
        dc = ", ".join(schema_sum["duplicate_columns"])
        add("PF-DUP-COL", "AMBER", "CLIENT", dc, f"Duplicate output column name(s) ({dc}) cause silent overwrite in dict/DataFrame consumers.", "Alias colliding join projections explicitly with AS.")
    if schema_sum["pii_columns"]:
        pc = ", ".join(schema_sum["pii_columns"])
        add("PF-PII-COL", "AMBER", "CLIENT", pc, f"PII-sensitive or tainted output projection(s) ({pc}) detected.", "Drop, aggregate, or rely on snowguard PII redaction before client export.")
    if dag["has_spill_risk"]:
        add("PF-SORT-SPILL", "AMBER", "WAREHOUSE", "Sort/Window", "Large Sort or WindowFunction (>=5M rows) risks SSD spill on small warehouses.", "Push WHERE partition filters below WindowFunction/ORDER BY or add QUALIFY/LIMIT.")

    rank = {"GREEN": 0, "AMBER": 1, "RED": 2}
    overall = max((f["severity"] for f in findings), key=lambda s: rank.get(s, 0), default="GREEN")
    pct_txt = f"{gs['partition_ratio'] * 100.0:.1f}%" if gs["partitions_total"] > 0 else "0.0% (metadata)"
    line1 = f"[PREFLIGHT {overall}] Warehouse ({wh_key}): scan={scan_mb:,.2f} MB ({gs['partitions_assigned']}/{gs['partitions_total']} parts, {pct_txt}), in_rows~{dag['input_rows_scanned']:,}, credits~{query_credits:.5f} (60s wake floor {wake_credits:.4f} cr / ${wake_credits * cfg.credit_price_usd:.2f})"
    line2 = f"[PREFLIGHT {overall}] Client Wire/RAM: cols={schema_sum['column_count']} ({pandas_bpr} Pandas B/row), out_rows~{exp_rows:,} (max {max_rows:,}), Arrow~{arrow_mb_exp:,.2f} MB, Pandas~{pandas_mb_exp:,.2f} MB, VPN~{vpn_sec_exp:.2f}s @ {vpn_mbs:.1f} MB/s"
    return PreflightReport(
        backend=backend, severity=overall, blocked=(overall == "RED"), sql_sha256=sql_hash, elapsed_ms=elapsed_ms,
        budget=cfg.to_dict(),
        warehouse_load={
            "warehouse_size": wh_key, "credits_per_hour": cph, "partitions_assigned": gs["partitions_assigned"],
            "partitions_total": gs["partitions_total"], "partition_ratio": round(gs["partition_ratio"], 6),
            "scan_bytes": scan_bytes, "scan_mb": scan_mb, "estimated_input_rows_scanned": dag["input_rows_scanned"],
            "estimated_exec_seconds": est_exec_s, "estimated_query_credits": query_credits, "cold_wake_floor_credits": wake_credits,
            "estimated_usd": round(query_credits * cfg.credit_price_usd, 4), "cold_wake_floor_usd": round(wake_credits * cfg.credit_price_usd, 4),
            "wake_floor_warning": bool(cfg.warehouse_cold_wake and scan_bytes > 0 and est_exec_s < 60.0), "table_scans": dag["table_scans"],
        },
        client_load={
            "column_count": schema_sum["column_count"], "wire_bytes_per_row": wire_bpr, "arrow_bytes_per_row": arrow_bpr, "pandas_bytes_per_row": pandas_bpr,
            "min_rows": min_rows, "expected_rows": exp_rows, "max_rows": max_rows, "wire_mb_expected": wire_mb_exp, "wire_mb_max": wire_mb_max,
            "arrow_mb_expected": arrow_mb_exp, "arrow_mb_max": arrow_mb_max, "pandas_ram_mb_expected": pandas_mb_exp, "pandas_ram_mb_max": pandas_mb_max,
            "vpn_mb_per_sec": round(vpn_mbs, 3), "vpn_transfer_seconds_expected": vpn_sec_exp, "vpn_transfer_seconds_max": vpn_sec_max,
            "duplicate_columns": schema_sum["duplicate_columns"], "pii_columns": schema_sum["pii_columns"], "semi_structured_columns": schema_sum["semi_structured_columns"],
            "columns": schema_sum["columns"],
            "parameter_check": {
                "qmark_count": ph.qmark_count, "bound_count": ph.bound_count, "count_match": ph.count_match,
                "unbound_compile_mode": ph.unbound_compile_mode, "sargable": len(smells["nonsargable_exprs"]) == 0, "nonsargable_exprs": smells["nonsargable_exprs"],
            },
        },
        dag={"root_id": dag["root_id"], "has_cartesian": dag["has_cartesian"], "has_spill_risk": dag["has_spill_risk"], "has_aggregate": dag["has_aggregate"], "has_limit": dag["has_limit"], "operators": dag["operators"]},
        findings=findings, static_findings=[f.to_dict() for f in static_findings], headsup_lines=[line1, line2],
    )


def run_client_preflight(
    client: GuardedSnowflakeClient, sql: str, params: Sequence[Any] | None = None,
    *, budget: PreflightBudget | None = None, catalog: Mapping[str, Any] | None = None,
) -> PreflightReport:
    """Policy-check, zero-scan preflight (Twin or Live Snowflake), and fail-closed audit logging."""
    t0 = time.perf_counter()
    if not isinstance(sql, str):
        raise SnowguardError("Invalid 'sql': expected a SQL string.")
    raw_hash = hashlib.sha256(sql.encode("utf-8")).hexdigest()
    prev = client.policy
    cfg = (budget or PreflightBudget()).validate()
    pf_policy = GuardPolicy(
        read_only=True, allow_write=False, max_rows=0, max_result_bytes=prev.max_result_bytes,
        redact_pii=prev.redact_pii, block_select_star=prev.block_select_star,
        exclude_databases=prev.exclude_databases, exclude_schemas=prev.exclude_schemas,
        exclude_tables=prev.exclude_tables, audit_log_path=prev.audit_log_path,
    )

    def _audit_fail(ev: str, st: str, sh: str, err: Exception) -> None:
        record_audit_event(
            prev.audit_log_path, event=ev, status=st, backend=client.backend_name,
            identity=client._identity_label(), sql_sha256=sh, error_type=type(err).__name__,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        )

    try:
        safe_sql = enforce_sql_policy(sql, pf_policy)
        tokens = tokenize_sql(safe_sql)
        first_kw = tokens[0].upper if tokens else ""
        if first_kw not in {"SELECT", "WITH"}:
            raise SnowguardPolicyError(f"preflight accepts only SELECT or WITH queries; got '{first_kw}'.")
        ph = analyze_preflight_params(safe_sql, params)
    except SnowguardError as exc:
        _audit_fail("policy_rejected", "rejected", raw_hash, exc)
        raise

    sql_hash = hashlib.sha256(safe_sql.encode("utf-8")).hexdigest()
    static_findings = analyze_sql(safe_sql)
    smells = _inspect_sql_signals(safe_sql, static_findings, ph)
    try:
        if client._twin is not None:
            plan, cols, merged_cat = collect_twin_signals(client, safe_sql, ph, static_findings, smells["sql_limit"], catalog)
        else:
            plan, cols, merged_cat = collect_live_signals(client, safe_sql, ph, catalog)
    except SnowguardPolicyError as exc:
        _audit_fail("policy_rejected", "rejected", sql_hash, exc)
        raise
    except Exception as exc:
        _audit_fail("query_error", "error", sql_hash, exc)
        raise

    report = evaluate_preflight(
        sql=safe_sql, plan=plan, columns=cols, catalog=merged_cat, params=params,
        budget=cfg, backend=client.backend_name, redact_pii=prev.redact_pii,
        elapsed_ms=(time.perf_counter() - t0) * 1000.0,
    )
    record_audit_event(
        prev.audit_log_path, event="preflight", status=report.severity.lower(), backend=client.backend_name,
        identity=client._identity_label(), sql_sha256=sql_hash,
        row_count=int(report.client_load["expected_rows"]),
        redacted_columns=list(report.client_load["pii_columns"]), elapsed_ms=report.elapsed_ms,
    )
    return report
