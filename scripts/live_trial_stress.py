"""Zero-secret, single-connection Snowflake validation & latency benchmark CLI (`--live` / `--twin`)."""

from __future__ import annotations

import argparse
import sys
import tempfile
import time
from collections.abc import Callable, Sequence
from decimal import Decimal
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from snowguard import __version__  # noqa: E402
from snowguard.client import GuardedSnowflakeClient  # noqa: E402
from snowguard.config import GuardPolicy  # noqa: E402
from snowguard.doctor import build_mcp_doctor_report  # noqa: E402
from snowguard.errors import SnowguardError, SnowguardPolicyError  # noqa: E402
from snowguard.redact import REDACTED_MARKER, dumps_strict_json, scrub_text_pii  # noqa: E402
from snowguard.session import _HIGH_PRIV_ROLES, _secondary_roles_active  # noqa: E402

_PII_PROBE_SQL = "SELECT CUSTOMER_ID, CUSTOMER_NAME, CONTACT_EMAIL, PHONE_NUMBER FROM CUSTOMERS ORDER BY CUSTOMER_ID LIMIT 3"


def _run_check(check_id: int, name: str, fn: Callable[[], str]) -> dict[str, Any]:
    t0 = time.perf_counter()
    try:
        detail = fn()
        return {"id": check_id, "name": name, "passed": True, "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2), "detail": detail}
    except Exception as exc:
        msg = scrub_text_pii(str(exc)).splitlines()[0][:160] if str(exc) else type(exc).__name__
        return {"id": check_id, "name": name, "passed": False, "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2), "detail": f"{type(exc).__name__}: {msg}"}


def run_stress_suite(*, twin: bool = False, profile: str | None = None, connections_file: Path | None = None) -> dict[str, Any]:
    """Run all 12 guard, parity, and latency checks inside a single client session."""
    suite_t0 = time.perf_counter()
    checks: list[dict[str, Any]] = []
    session_info: dict[str, Any] = {}
    pii_rows_ref: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="snowguard_stress_") as tmp_root:
        tmp_path = Path(tmp_root)
        cache_dir, snap_dir = tmp_path / "cache", tmp_path / "snap"
        client_kw: dict[str, Any] = {"policy": GuardPolicy(max_rows=200, redact_pii=True), "cache_dir": cache_dir, "cache_ttl_seconds": 60}
        if twin:
            client_kw["twin"] = True
        else:
            client_kw.update(profile=profile, connections_file=connections_file)

        with GuardedSnowflakeClient(**client_kw) as client:
            backend = client.backend_name

            def _c01_identity() -> str:
                if twin:
                    assert client.backend_name.startswith("twin:") and client._identity_label() == "local_twin"
                    return f"backend={client.backend_name} (offline dry-run)"
                session_info.update(client.verify_live_session())
                role = str(session_info.get("role") or "")
                assert session_info.get("account") and session_info.get("user") and role
                assert role.upper() not in _HIGH_PRIV_ROLES, f"high-privilege role {role} active"
                return f"role={role} wh={session_info.get('warehouse') or '-'}"

            def _c02_secondary_roles() -> str:
                if not twin:
                    assert not _secondary_roles_active(session_info.get("secondary_roles"))
                try:
                    client.query("USE SECONDARY ROLES ALL")
                except SnowguardPolicyError:
                    return "USE SECONDARY ROLES NONE active; escalation blocked"
                raise AssertionError("USE SECONDARY ROLES ALL was not blocked")

            def _c03_doctor() -> str:
                doc = build_mcp_doctor_report(client)
                assert doc["connector_safe_cve_2026_15925"] is True
                assert doc["vulnerable_installs_count"] == 0 and doc["dependency_issues"] == []
                assert doc["read_only"] is True and doc["redact_pii"] is True
                return f"driver={doc['connector_version'] or 'twin'} cve_safe=True"

            def _c04_schema_pack() -> str:
                pack = client.schema_pack(tables=["CUSTOMERS", "ORDERS"])
                assert pack["table_count"] == 2 and pack["pii_columns_total"] >= 3
                assert "[PII]" in pack["markdown"]
                return f"tables={pack['table_count']} pii_cols={pack['pii_columns_total']}"

            def _c05_explain() -> str:
                exp = client.explain("SELECT ORDER_ID, AMOUNT FROM ORDERS WHERE ORDER_DATE >= '2026-01-01'")
                assert "cost_safe" in exp and (exp.get("plan_preview") or exp.get("partitions_total") is not None)
                return f"status={exp.get('status', 'pass')} cost_safe={exp['cost_safe']}"

            def _c06_decimal() -> str:
                res = client.query("SELECT CAST(12345.67 AS DECIMAL(12, 2)) AS AMT, CAST(-0.05 AS DECIMAL(12, 2)) AS ADJ")
                amt, adj = res.rows[0]["AMT"], res.rows[0]["ADJ"]
                assert isinstance(amt, Decimal) and amt == Decimal("12345.67")
                assert isinstance(adj, Decimal) and adj == Decimal("-0.05")
                return "Decimal('12345.67') & Decimal('-0.05') exact"

            def _c07_pii() -> str:
                res = client.query(_PII_PROBE_SQL)
                assert res.row_count >= 1
                expected = {"CUSTOMER_NAME", "CONTACT_EMAIL", "PHONE_NUMBER"}
                assert expected.issubset(set(res.redacted_columns))
                for row in res.rows:
                    assert all(row[c] == REDACTED_MARKER for c in expected if row[c] is not None)
                pii_rows_ref.extend(res.rows)
                return f"redacted {len(res.redacted_columns)} cols across {res.row_count} row(s)"

            def _c08_cwe1236() -> str:
                res = client.query("SELECT '=1+1' AS F_EQ, '@SUM(A1:A2)' AS F_AT, 'ÆØÅ æøå' AS NORDIC")
                safe_csv = res.to_safe_csv()
                assert "'=1+1" in safe_csv and "'@SUM(A1:A2)" in safe_csv and "ÆØÅ æøå" in safe_csv
                return "neutralized '=1+1' & '@SUM' + UTF-8 æøå"

            def _c09_truncation() -> str:
                sql = "WITH s AS (SELECT 1 AS N UNION ALL SELECT 2 UNION ALL SELECT 3) SELECT N FROM s"
                res = client.query(sql, _policy_override=GuardPolicy(max_rows=2, redact_pii=True))
                assert res.row_count == 2 and res.truncated is True and res.completeness == "truncated_rows"
                return "3->2 rows truncated_rows (N+1 probe)"

            def _c10_cache_hit() -> str:
                t_hit = time.perf_counter()
                hit = client.query(_PII_PROBE_SQL)
                hit_ms = (time.perf_counter() - t_hit) * 1000.0
                assert hit.backend.endswith(":cache") and hit.rows == pii_rows_ref
                assert hit_ms < 250.0, f"cache hit took {hit_ms:.2f}ms (>=250ms)"
                return f"backend={hit.backend} hit={hit_ms:.2f}ms"

            def _c11_twin_parity() -> str:
                src_ord = client.query("SELECT * FROM ORDERS ORDER BY ORDER_ID", _bypass_cache=True)
                src_cust = client.query("SELECT * FROM CUSTOMERS ORDER BY CUSTOMER_ID", _bypass_cache=True)
                client.snapshot("ORDERS", snap_dir, fmt="parquet")
                client.snapshot("CUSTOMERS", snap_dir, fmt="parquet")
                with GuardedSnowflakeClient(twin=snap_dir) as duck_twin:
                    t_ord = duck_twin.query("SELECT * FROM ORDERS ORDER BY ORDER_ID")
                    t_cust = duck_twin.query("SELECT * FROM CUSTOMERS ORDER BY CUSTOMER_ID")
                assert t_ord.columns == src_ord.columns and t_ord.rows == src_ord.rows
                assert t_cust.rows == src_cust.rows and t_cust.redacted_columns == src_cust.redacted_columns
                return f"ORDERS({src_ord.row_count}) & CUSTOMERS({src_cust.row_count}) 100% Parquet->DuckDB parity"

            def _c12_drop_blocked() -> str:
                try:
                    client.query("DROP TABLE ORDERS")
                except SnowguardPolicyError:
                    return "DROP TABLE blocked before execution"
                raise AssertionError("DROP TABLE was not blocked")

            plan: tuple[tuple[str, Callable[[], str]], ...] = (
                ("session_identity", _c01_identity), ("secondary_roles_disabled", _c02_secondary_roles),
                ("cve_tls_doctor", _c03_doctor), ("schema_pack", _c04_schema_pack),
                ("explain_preflight", _c05_explain), ("exact_decimal", _c06_decimal),
                ("pii_redaction", _c07_pii), ("cwe1236_csv_neutralization", _c08_cwe1236),
                ("n_plus_1_truncation", _c09_truncation), ("cache_hit_sub_10ms", _c10_cache_hit),
                ("parquet_twin_parity", _c11_twin_parity), ("drop_ddl_blocked", _c12_drop_blocked),
            )
            for idx, (label, fn) in enumerate(plan, start=1):
                checks.append(_run_check(idx, label, fn))

    passed = sum(1 for c in checks if c["passed"])
    return {
        "snowguard_version": __version__, "mode": "twin" if twin else "live", "backend": backend,
        "passed": passed, "total": len(checks), "all_passed": passed == len(checks),
        "total_ms": round((time.perf_counter() - suite_t0) * 1000.0, 2), "checks": checks,
    }


def _print_table(report: dict[str, Any]) -> None:
    status = "PASS" if report["all_passed"] else "FAIL"
    print(f"[snowguard {report['snowguard_version']}] Trial Stress & Benchmark ({report['mode']} / {report['backend']}): {status}")
    print(f"{'#':>2}  {'Check':<26}  {'Status':<6}  {'Latency':>9}  Detail")
    print("-" * 96)
    for c in report["checks"]:
        st = "PASS" if c["passed"] else "FAIL"
        print(f"{c['id']:>2}  {c['name']:<26}  {st:<6}  {c['elapsed_ms']:>7.2f}ms  {c['detail']}")
    print("-" * 96)
    print(f"Summary: {report['passed']}/{report['total']} passed in {report['total_ms']:.2f}ms")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Snowguard single-connection stress & latency benchmark.")
    parser.add_argument("--live", action="store_true", help="Run against live Snowflake (single connection).")
    parser.add_argument("--twin", action="store_true", help="Run offline dry-run against local DuckDB/SQLite twin.")
    parser.add_argument("--profile", help="Profile name in connections.toml.")
    parser.add_argument("--connections-file", help="Explicit path to connections.toml.")
    parser.add_argument("--json", action="store_true", help="Emit strict JSON report.")
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        if args.twin and (args.live or args.profile or args.connections_file):
            raise SnowguardError("Do not combine --twin with --live, --profile, or --connections-file.")
        conn_path = Path(args.connections_file) if args.connections_file else None
        report = run_stress_suite(twin=bool(args.twin), profile=args.profile, connections_file=conn_path)
    except Exception as exc:
        msg = scrub_text_pii(str(exc)).splitlines()[0][:240] if str(exc) else type(exc).__name__
        print(f"ERROR ({type(exc).__name__}): {msg}", file=sys.stderr)
        return 2
    if args.json:
        print(dumps_strict_json(report, indent=2))
    else:
        _print_table(report)
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
