"""Unit, differential DAG-oracle, CLI, MCP, and Enterprise Red-Team tests for `snowguard preflight`."""

from __future__ import annotations

import json
import os
import random
import stat
import sys
import types
from collections.abc import Iterator
from contextlib import contextmanager
from decimal import Decimal
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from snowguard import GuardedSnowflakeClient, GuardPolicy, PreflightBudget, PreflightReport
from snowguard.cli import build_parser
from snowguard.cli import main as cli_main
from snowguard.config import ConnectionProfile
from snowguard.errors import SnowguardError, SnowguardPolicyError, SnowguardSecurityError
from snowguard.mcp_server import SnowguardMcpServer
from snowguard.preflight import evaluate_preflight
from snowguard.preflight_dag import oracle_evaluate_plan, propagate_plan_dag
from snowguard.preflight_schema import columns_from_snowflake_describe


def _random_dag(rng: random.Random) -> tuple[dict[str, Any], dict[str, Any], int | None]:
    tables = {
        f"DB.SC.T{i}": {
            "row_count": rng.choice([0, 5, 250, 12_000, 1_500_000]),
            "bytes": rng.randint(1024, 90_000_000),
            "distinct_estimates": {"K1": rng.randint(2, 40)} if rng.random() < 0.4 else {},
        }
        for i in range(4)
    }
    ops: list[dict[str, Any]] = [{"id": 0, "operation": "Result", "expressions": ["C1"]}]
    seq = [100]

    def alloc() -> int:
        seq[0] -= 1
        return seq[0]

    def build(depth: int, parent: int) -> None:
        oid = alloc()
        if depth <= 0 or rng.random() < 0.3:
            pt = rng.choice([0, 1, 8, 16])
            pa = 0 if pt == 0 else rng.randint(0, pt)
            ops.append({"id": oid, "operation": "TableScan", "objects": [rng.choice(tuple(tables))], "partitionsTotal": pt, "partitionsAssigned": pa, "bytesAssigned": pa * 65536, "parentOperators": [parent]})
            return
        kind = rng.choice(["Filter_eq", "Filter_range", "Filter_qual", "JoinFilter", "InnerJoin", "LeftOuterJoin", "RightOuterJoin", "FullOuterJoin", "SemiJoin", "AntiJoin", "CartesianJoin", "UnionAll", "Agg0", "Agg1", "Agg2Phase", "WindowFunction", "Sort", "Limit"])
        if kind.startswith("Filter"):
            ex = ["ROW_NUMBER() OVER (PARTITION BY K1) = 1"] if kind == "Filter_qual" else (["K1 = 1"] if kind == "Filter_eq" else ["D BETWEEN 1 AND 9"])
            ops.append({"id": oid, "operation": "Filter", "expressions": ex, "parentOperators": [parent]})
            build(depth - 1, oid)
        elif kind in {"InnerJoin", "LeftOuterJoin", "RightOuterJoin", "FullOuterJoin", "SemiJoin", "AntiJoin", "CartesianJoin"}:
            ops.append({"id": oid, "operation": kind, "expressions": [] if kind == "CartesianJoin" else ["joinKey: (L.ID = R.ID)"], "parentOperators": [parent]})
            build(depth - 1, oid)
            build(depth - 1, oid)
        elif kind == "UnionAll":
            ops.append({"id": oid, "operation": "UnionAll", "expressions": [], "parentOperators": [parent]})
            build(depth - 1, oid)
            build(depth - 1, oid)
        elif kind == "Agg2Phase":
            gx = ["aggExprs: [COUNT(*)]", "groupKeys: [K1, K2]"]
            ops.append({"id": oid, "operation": "Aggregate", "expressions": gx, "parentOperators": [parent]})
            cid = alloc()
            ops.append({"id": cid, "operation": "Aggregate", "expressions": gx, "parentOperators": [oid]})
            build(depth - 1, cid)
        elif kind.startswith("Agg"):
            gx = ["aggExprs: [COUNT(*)]"] if kind == "Agg0" else ["aggExprs: [COUNT(*)]", "groupKeys: [K1]"]
            ops.append({"id": oid, "operation": "Aggregate", "expressions": gx, "parentOperators": [parent]})
            build(depth - 1, oid)
        elif kind == "Limit":
            ops.append({"id": oid, "operation": "Limit", "expressions": [f"rowCount: {rng.choice([1, 10, 200])}"], "parentOperators": [parent]})
            build(depth - 1, oid)
        else:
            ops.append({"id": oid, "operation": kind, "expressions": [], "parentOperators": [parent]})
            build(depth - 1, oid)

    build(rng.randint(1, 4), 0)
    return {"GlobalStats": {"partitionsTotal": 16, "partitionsAssigned": 4, "bytesAssigned": 262144}, "Operations": [ops]}, {"tables": tables}, rng.choice([None, 25, 500])


def test_dag_propagator_matches_recursive_oracle_and_rejects_cycles() -> None:
    rng = random.Random(20261226)
    for trial in range(150):
        plan, cat, lim = _random_dag(rng)
        dag = propagate_plan_dag(plan, cat, sql_limit=lim)
        rr = dag["result_rows"]
        got = (rr["min_rows"], rr["expected_rows"], rr["max_rows"])
        assert got == oracle_evaluate_plan(plan, cat, sql_limit=lim), f"trial {trial}"
        assert 0 <= got[0] <= got[1] <= got[2]

    meta_plan = {"GlobalStats": {"partitionsTotal": 0, "partitionsAssigned": 0, "bytesAssigned": 0}, "Operations": [[{"id": 0, "operation": "Result", "expressions": ["COUNT(*)"]}, {"id": 1, "operation": "Generator", "expressions": [], "parentOperators": [0]}]]}
    assert oracle_evaluate_plan(meta_plan) == (1, 1, 1)

    cyclic = {"GlobalStats": {}, "Operations": [[{"id": 0, "operation": "Result"}, {"id": 1, "operation": "Filter", "parentOperators": [0, 2]}, {"id": 2, "operation": "Filter", "parentOperators": [1]}]]}
    with pytest.raises(SnowguardError, match="Cycle"):
        propagate_plan_dag(cyclic)


def test_green_amber_red_ram_scan_credit_and_smell_thresholds() -> None:
    cat = {"tables": {"SYNTH_DB.SOP.FACT_DEMAND": {"row_count": 60_000_000, "bytes": 960_000_000}}}
    red_plan = {"GlobalStats": {"partitionsTotal": 16, "partitionsAssigned": 16, "bytesAssigned": 960_000_000}, "Operations": [[{"id": 0, "operation": "Result", "expressions": ["PLANT", "SKU", "DEMAND_DATE", "QTY", "REV"]}, {"id": 1, "operation": "TableScan", "objects": ["SYNTH_DB.SOP.FACT_DEMAND"], "partitionsTotal": 16, "partitionsAssigned": 16, "bytesAssigned": 960_000_000, "parentOperators": [0]}]]}
    cols_5 = columns_from_snowflake_describe([{"name": "PLANT", "type": "TEXT"}, {"name": "SKU", "type": "TEXT"}, {"name": "DEMAND_DATE", "type": "DATE"}, {"name": "QTY", "type": "FIXED", "precision": 18, "scale": 2}, {"name": "REV", "type": "FIXED", "precision": 18, "scale": 2}])
    rep_red = evaluate_preflight(sql="SELECT * FROM SYNTH_DB.SOP.FACT_DEMAND", plan=red_plan, columns=cols_5, catalog=cat)
    assert isinstance(rep_red, PreflightReport) and rep_red.severity == "RED" and rep_red.blocked is True
    assert rep_red["client_load"]["expected_rows"] == 60_000_000 and rep_red["client_load"]["pandas_ram_mb_expected"] > 10_000.0
    assert {"PF-CLIENT-RAM", "PF-CLIENT-ROWS", "PF-SELECT-STAR", "PF-SCAN-BYTES"} <= {f["rule"] for f in rep_red.findings}

    green_plan = {"GlobalStats": {"partitionsTotal": 16, "partitionsAssigned": 2, "bytesAssigned": 42_000_000}, "Operations": [[{"id": 0, "operation": "Result", "expressions": ["PLANT", "S"]}, {"id": 1, "operation": "Aggregate", "expressions": ["aggExprs: [SUM(QTY)]", "groupKeys: [FACT_DEMAND.PLANT]"], "parentOperators": [0]}, {"id": 2, "operation": "Filter", "expressions": ["DEMAND_DATE BETWEEN '2025-03-01' AND '2025-03-31'"], "parentOperators": [1]}, {"id": 3, "operation": "TableScan", "objects": ["SYNTH_DB.SOP.FACT_DEMAND"], "partitionsTotal": 16, "partitionsAssigned": 2, "bytesAssigned": 42_000_000, "parentOperators": [2]}]]}
    cols_2 = columns_from_snowflake_describe([{"name": "PLANT", "type": "TEXT"}, {"name": "S", "type": "FIXED", "precision": 38, "scale": 2}])
    rep_green = evaluate_preflight(
        sql="SELECT PLANT, SUM(QTY) AS S FROM SYNTH_DB.SOP.FACT_DEMAND WHERE DEMAND_DATE BETWEEN ? AND ? GROUP BY 1",
        plan=green_plan, columns=cols_2, catalog=cat, params=["2025-03-01", "2025-03-31"],
    )
    assert rep_green.severity == "GREEN" and rep_green.blocked is False
    assert rep_green.client_load["pandas_ram_mb_expected"] < 5.0

    amber_cols = columns_from_snowflake_describe([{"name": "ID", "type": "TEXT"}, {"name": "ID", "type": "TEXT"}, {"name": "PAYLOAD", "type": "VARIANT"}])
    amber_plan = {"GlobalStats": {"partitionsTotal": 16, "partitionsAssigned": 4, "bytesAssigned": 150_000_000}, "Operations": [[{"id": 0, "operation": "Result"}, {"id": 1, "operation": "Sort", "parentOperators": [0]}, {"id": 2, "operation": "TableScan", "objects": ["SYNTH_DB.SOP.FACT_DEMAND"], "partitionsTotal": 16, "partitionsAssigned": 4, "bytesAssigned": 150_000_000, "parentOperators": [1]}]]}
    rep_amber = evaluate_preflight(
        sql="SELECT a.ID, b.ID, a.PAYLOAD FROM SYNTH_DB.SOP.FACT_DEMAND a WHERE YEAR(DEMAND_DATE) = 2025 AND SKU LIKE '%X' LIMIT 50",
        plan=amber_plan, columns=amber_cols, catalog=cat,
    )
    assert rep_amber.severity == "AMBER"
    assert {"PF-SCAN-BYTES", "PF-NONSARGABLE", "PF-VARIANT-MEGA", "PF-DUP-COL", "PF-SORT-SPILL"} <= {f["rule"] for f in rep_amber.findings}

    rep_cr = evaluate_preflight(sql="SELECT PLANT FROM SYNTH_DB.SOP.FACT_DEMAND LIMIT 1", plan=green_plan, columns=cols_2[:1], catalog=cat, budget=PreflightBudget(warehouse_size="4XLARGE", max_credits=0.1))
    assert rep_cr.severity == "RED" and any(f["rule"] == "PF-CREDITS" for f in rep_cr.findings)


def test_finding02_twin_modes_and_mixed_flags_fail_closed(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    data_dir = tmp_path / "twin_data"
    data_dir.mkdir()
    (data_dir / "demand.csv").write_text("PLANT,DEMAND_DATE,QTY\nP1,2025-03-10,100\nP2,2025-03-20,250\n", encoding="utf-8")
    conn_toml = tmp_path / "connections.toml"
    conn_toml.write_text('[ro]\naccount="org-acct"\nuser="u@example.invalid"\nrole="RO"\n', encoding="utf-8")

    with (
        patch.dict(os.environ, {"SNOWFLAKE_CONNECTIONS_FILE": str(conn_toml)}),
        patch.object(GuardedSnowflakeClient, "_connect_live", side_effect=AssertionError("live touched")),
    ):
        rc = cli_main(["preflight", "SELECT PLANT, SUM(QTY) AS S FROM DEMAND WHERE DEMAND_DATE BETWEEN ? AND ? GROUP BY 1", "--param", "2025-03-01", "--param", "2025-03-31", "--twin-dir", str(data_dir), "--format", "json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["backend"].startswith("twin:") and out["severity"] == "GREEN"

    assert cli_main(["preflight", "SELECT 1", "--twin-dir", str(data_dir), "--profile", "ro"]) == 2
    assert "Refusing mixed local" in capsys.readouterr().err

    for prefer_sqlite in (False, True):
        with GuardedSnowflakeClient(twin=True, prefer_sqlite_twin=prefer_sqlite) as client:
            r_ok = client.preflight("SELECT REGION, COUNT(*) AS N FROM ORDERS WHERE ORDER_DATE >= ? GROUP BY 1", params=["2026-01-01"])
            assert r_ok.severity == "GREEN" and r_ok.client_load["expected_rows"] <= 12
            r_cross = client.preflight("SELECT c.CUSTOMER_ID, o.ORDER_ID FROM CUSTOMERS c CROSS JOIN ORDERS o")
            assert r_cross.severity == "RED" and any(f["rule"] == "PF-CARTESIAN" for f in r_cross.findings)
            r_unbound = client.preflight("SELECT ORDER_ID FROM ORDERS WHERE REGION = ? LIMIT ?")
            assert r_unbound.client_load["parameter_check"]["unbound_compile_mode"] is True


def test_finding05_and_06_zero_sql_leak_pii_taint_and_param_binding(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    data_dir = tmp_path / "cust_dir"
    data_dir.mkdir()
    (data_dir / "customers.csv").write_text("CUSTOMER_ID,CUSTOMER_NAME,CONTACT_EMAIL\nC1,Alice,alice@example.invalid\n", encoding="utf-8")
    audit = tmp_path / "audit.jsonl"

    secret = "TOP_SECRET_LITERAL_99182"
    queries = (
        f"SELECT '{secret}' AS X FROM CUSTOMERS",
        f"SELECT '{secret}', CUSTOMER_ID FROM CUSTOMERS WHERE CUSTOMER_NAME = '{secret}'",
    )
    for q in queries:
        assert cli_main(["preflight", q, "--twin-dir", str(data_dir), "--format", "json"]) == 0
        raw_stdout = capsys.readouterr().out
        assert secret not in raw_stdout
        parsed = json.loads(raw_stdout)
        assert "sql" not in parsed and "executed_sql" not in parsed and len(parsed["sql_sha256"]) == 64

    with GuardedSnowflakeClient(twin=True, policy=GuardPolicy(audit_log_path=audit)) as client:
        rep_taint = client.preflight(
            f"WITH c(cid, masked) AS (SELECT CUSTOMER_ID, UPPER(CONTACT_EMAIL) FROM CUSTOMERS WHERE NOTES != '{secret}') "
            "SELECT cid, masked AS SAFE_LOOKING_ALIAS FROM c"
        )
        assert "SAFE_LOOKING_ALIAS" in rep_taint.client_load["pii_columns"]
        assert any(f["rule"] == "PF-PII-COL" for f in rep_taint.findings)
        assert secret not in rep_taint.to_json() and secret not in rep_taint.to_markdown()

        mcp_resp = SnowguardMcpServer(client).handle_request({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "snowflake_preflight", "arguments": {"sql": f"SELECT '{secret}' AS X, CONTACT_EMAIL FROM CUSTOMERS WHERE REGION = ?", "params": ["US"]}},
        })
        assert mcp_resp is not None and mcp_resp["result"]["isError"] is False
        mcp_txt = mcp_resp["result"]["content"][0]["text"]
        assert secret not in mcp_txt and "sql_sha256" in json.loads(mcp_txt)

        r_like = client.preflight("SELECT ORDER_ID FROM ORDERS WHERE CHANNEL LIKE '%API%' AND REGION = ? -- comment?", params=["US"])
        assert r_like.client_load["parameter_check"]["qmark_count"] == 1
        with pytest.raises(SnowguardError, match="Parameter count mismatch"):
            client.preflight("SELECT ORDER_ID FROM ORDERS WHERE REGION = ? AND CHANNEL = ?", params=["US"])

    with GuardedSnowflakeClient(twin=True, prefer_sqlite_twin=True) as sq_client:
        r_sq_comment = sq_client.preflight("SELECT ORDER_ID FROM ORDERS WHERE CHANNEL LIKE '%API%' AND REGION = ? -- comment?", params=["US"])
        assert r_sq_comment.severity == "AMBER" and r_sq_comment.client_load["parameter_check"]["qmark_count"] == 1
        assert sq_client.preflight("SELECT ORDER_ID FROM ORDERS WHERE REGION = ? -- comment?", params=["US"]).severity == "GREEN"

    gk_plan = {
        "GlobalStats": {"partitionsTotal": 1, "partitionsAssigned": 1, "bytesAssigned": 4096},
        "Operations": [[
            {"id": 0, "operation": "Result", "expressions": ["G1", "G2", "G3"]},
            {"id": 1, "operation": "Aggregate", "expressions": [f"groupKeys: ['a, ] {secret}, b', COALESCE(A, B), \"C\".\"SEGMENT\"]"], "parentOperators": [0]},
            {"id": 2, "operation": "TableScan", "objects": ["ORDERS"], "partitionsTotal": 1, "partitionsAssigned": 1, "bytesAssigned": 4096, "parentOperators": [1]},
        ]],
    }
    gk_rep = evaluate_preflight(sql=f"SELECT '{secret}', COALESCE(REGION, CHANNEL), REGION FROM ORDERS GROUP BY 1, 2, 3", plan=gk_plan)
    assert secret not in gk_rep.to_json()
    agg_op = next(op for op in gk_rep.dag["operators"] if op["operation"] == "Aggregate")
    assert agg_op["group_keys"] == ["EXPR_1", "EXPR_2", "C.SEGMENT"]

    coalesce_plan = {
        "GlobalStats": {"partitionsTotal": 1, "partitionsAssigned": 1, "bytesAssigned": 4096},
        "Operations": [[
            {"id": 0, "operation": "Result", "expressions": ["K"]},
            {"id": 1, "operation": "Aggregate", "expressions": ["groupKeys: [COALESCE(A, B)]"], "parentOperators": [0]},
            {"id": 2, "operation": "TableScan", "objects": ["BIG_T"], "partitionsTotal": 1, "partitionsAssigned": 1, "bytesAssigned": 4096, "parentOperators": [1]},
        ]],
    }
    dag_1k = propagate_plan_dag(coalesce_plan, {"tables": {"BIG_T": {"row_count": 100_000_000, "bytes": 4096}}})
    assert dag_1k["operators"][1]["group_keys"] == ["EXPR_1"] and dag_1k["result_rows"]["expected_rows"] == 5_000

    assert secret not in audit.read_text(encoding="utf-8")


def test_finding08_audit_0600_and_fail_closed_on_oserror(tmp_path: Path) -> None:
    audit = tmp_path / "pf_audit.jsonl"
    out_file = tmp_path / "pf_out.json"
    with GuardedSnowflakeClient(twin=True, policy=GuardPolicy(audit_log_path=audit)) as client:
        client.preflight("SELECT ORDER_ID FROM ORDERS")
        with pytest.raises(SnowguardPolicyError):
            client.preflight("DROP TABLE ORDERS")
    if os.name != "nt":
        assert stat.S_IMODE(audit.stat().st_mode) == 0o600
    events = [json.loads(line)["event"] for line in audit.read_text(encoding="utf-8").splitlines()]
    assert events == ["preflight", "policy_rejected"]

    assert cli_main(["preflight", "SELECT ORDER_ID FROM ORDERS", "--twin", "--json", "--out", str(out_file)]) == 0
    if os.name != "nt":
        assert stat.S_IMODE(out_file.stat().st_mode) == 0o600

    bad_audit = tmp_path / "audit_dir"
    bad_audit.mkdir()
    with GuardedSnowflakeClient(twin=True, policy=GuardPolicy(audit_log_path=bad_audit)) as broken:
        with pytest.raises(SnowguardSecurityError, match="Audit log write failed"):
            broken.preflight("SELECT ORDER_ID FROM ORDERS")
        with pytest.raises(SnowguardSecurityError, match="Audit log write failed"):
            broken.preflight("DROP TABLE ORDERS")


@contextmanager
def _mock_live_client(
    describe_meta: list[tuple[Any, ...]],
    explain_plan: dict[str, Any],
    catalog_rows: list[tuple[Any, ...]],
    *,
    policy: GuardPolicy | None = None,
) -> Iterator[tuple[GuardedSnowflakeClient, MagicMock]]:
    cur = MagicMock()
    cur.fetch_arrow_all.side_effect = RuntimeError("use rowset")
    cur.describe.return_value = describe_meta
    executed: list[tuple[str, Any]] = []

    def _exec(sql: str, params: Any = None) -> None:
        executed.append((sql, params))
        if sql.startswith("EXPLAIN USING JSON"):
            cur.description = [("content",)]
            cur.fetchall.return_value = [(json.dumps(explain_plan),)]
        elif "INFORMATION_SCHEMA.TABLES" in sql:
            cur.description = [("TABLE_CATALOG",), ("TABLE_SCHEMA",), ("TABLE_NAME",), ("ROW_COUNT",), ("BYTES",)]
            cur.fetchall.return_value = catalog_rows
        else:
            raise AssertionError(f"Unexpected live query: {sql}")

    cur.execute.side_effect = _exec
    conn = MagicMock(account="org-acct", user="u@example.invalid", role="RO", warehouse="WH")
    conn.cursor.return_value = cur
    fake_conn = types.SimpleNamespace(connect=lambda **_: conn)
    fake_sf = types.SimpleNamespace(connector=fake_conn)
    prof = ConnectionProfile(name="ro", account="org-acct", user="u@example.invalid", role="RO", warehouse="WH", database="SYNTH_DB", schema="SOP")
    with (
        patch("snowguard.cve_tls._installed_package_version", return_value="4.8.1"),
        patch("snowguard.cve_tls.verify_package_floor", return_value=None),
        patch("snowguard.client.configure_corporate_tls", return_value=(True, "ok")),
        patch.dict(sys.modules, {"snowflake": fake_sf, "snowflake.connector": fake_conn}),
        GuardedSnowflakeClient(profile=prof, policy=policy) as live,
    ):
        cur.executed_calls = executed
        yield live, cur


def test_finding12_policy_retention_and_mocked_live_session_blocks_excluded_plan_objects(tmp_path: Path) -> None:
    audit = tmp_path / "f12_audit.jsonl"
    pol = GuardPolicy(block_select_star=True, exclude_tables=("SECRET_PAYROLL",), audit_log_path=audit)
    with GuardedSnowflakeClient(twin=True, policy=pol) as client:
        for forbidden in (
            "DROP TABLE ORDERS",
            "SHOW TABLES",
            "SELECT * FROM ORDERS",
            "SELECT SALARY FROM SECRET_PAYROLL",
            "SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES",
            "SELECT LOGIN_NAME FROM SNOWFLAKE.ACCOUNT_USAGE.USERS",
        ):
            with pytest.raises(SnowguardPolicyError):
                client.preflight(forbidden)

    ok_plan = {"GlobalStats": {"partitionsTotal": 16, "partitionsAssigned": 2, "bytesAssigned": 32_000_000}, "Operations": [[{"id": 0, "operation": "Result", "expressions": ["PLANT", "S"]}, {"id": 1, "operation": "Aggregate", "expressions": ["groupKeys: [PLANT]"], "parentOperators": [0]}, {"id": 2, "operation": "Filter", "expressions": ["DEMAND_DATE BETWEEN '2025-03-01' AND '2025-03-31'"], "parentOperators": [1]}, {"id": 3, "operation": "TableScan", "objects": ["SYNTH_DB.SOP.FACT_DEMAND"], "partitionsTotal": 16, "partitionsAssigned": 2, "bytesAssigned": 32_000_000, "parentOperators": [2]}]]}
    meta = [("PLANT", 2, None, 16, None, None, True), ("S", 0, None, None, 38, 2, True)]
    with _mock_live_client(meta, ok_plan, [("SYNTH_DB", "SOP", "FACT_DEMAND", 60_000_000, 960_000_000)], policy=GuardPolicy(exclude_tables=("SECRET_PAYROLL",))) as (live, cur):
        rep = live.preflight("SELECT PLANT, SUM(QTY) AS S FROM SYNTH_DB.SOP.FACT_DEMAND WHERE DEMAND_DATE BETWEEN ? AND ? GROUP BY 1", params=["2025-03-01", "2025-03-31"])
        assert rep.severity == "GREEN" and rep.warehouse_load["partitions_assigned"] == 2
        assert any("INFORMATION_SCHEMA.TABLES" in s and p == ("SOP", "FACT_DEMAND") for s, p in cur.executed_calls)

    view_leak_plan = {"GlobalStats": {"partitionsTotal": 1, "partitionsAssigned": 1, "bytesAssigned": 1024}, "Operations": [[{"id": 0, "operation": "Result"}, {"id": 1, "operation": "TableScan", "objects": ["SYNTH_DB.SOP.SECRET_PAYROLL"], "partitionsTotal": 1, "partitionsAssigned": 1, "bytesAssigned": 1024, "parentOperators": [0]}]]}
    with _mock_live_client(meta[:1], view_leak_plan, [], policy=GuardPolicy(exclude_tables=("SECRET_PAYROLL",), audit_log_path=audit)) as (live_v, cur_v):
        with pytest.raises(SnowguardPolicyError, match="SECRET_PAYROLL"):
            live_v.preflight("SELECT PLANT FROM SYNTH_DB.SOP.V_SAFE_WRAPPER")
        assert not any("INFORMATION_SCHEMA.TABLES" in s for s, _ in cur_v.executed_calls)


def test_finding16_mcp_containment_nan_inf_strict_exit_and_no_abbrev(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        build_parser().parse_args(["preflight", "--twi", "SELECT 1"])
    with pytest.raises(SystemExit):
        build_parser().parse_args(["preflight", "--twin", "--stri", "SELECT 1"])

    for bad_budget in (
        {"max_scan_mb": float("nan")},
        {"max_client_ram_mb": float("inf")},
        {"max_credits": float("-inf")},
        {"max_scan_mb": "NaN"},
        {"max_client_rows": True},
        {"max_client_rows": 0},
        {"warehouse_size": "GIGANTIC"},
    ):
        with pytest.raises(SnowguardError):
            PreflightBudget.from_mapping(bad_budget)

    with GuardedSnowflakeClient(twin=True) as client:
        for bad_param in ([float("nan")], [float("inf")], [Decimal("NaN")], [{"nested": 1}], ["bad\x00nul"]):
            with pytest.raises(SnowguardError):
                client.preflight("SELECT ORDER_ID FROM ORDERS WHERE REGION = ?", params=bad_param)

        server = SnowguardMcpServer(client)
        tools = server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert tools is not None
        pf_tool = next(t for t in tools["result"]["tools"] if t["name"] == "snowflake_preflight")
        assert pf_tool["annotations"]["readOnlyHint"] is True

        for idx, bad_args in enumerate(
            [
                "not-an-object",
                {"sql": ""},
                {"sql": "SELECT ORDER_ID FROM ORDERS WHERE REGION = ?", "params": "not-a-list"},
                {"sql": "SELECT ORDER_ID FROM ORDERS WHERE REGION = ?", "params": {"a": 1}},
                {"sql": "SELECT ORDER_ID FROM ORDERS", "max_scan_mb": "Infinity"},
                {"sql": "DROP TABLE ORDERS"},
            ],
            start=10,
        ):
            r_bad = server.handle_request({"jsonrpc": "2.0", "id": idx, "method": "tools/call", "params": {"name": "snowflake_preflight", "arguments": bad_args}})
            assert r_bad is not None and r_bad["result"]["isError"] is True
            err_obj = json.loads(r_bad["result"]["content"][0]["text"])
            assert "correlation_id" in err_obj and len(err_obj["correlation_id"]) == 12

        r_after = server.handle_request({"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": {"name": "snowflake_preflight", "arguments": {"sql": "SELECT ORDER_ID FROM ORDERS", "format": "markdown"}}})
        assert r_after is not None and r_after["result"]["isError"] is False
        assert "Snowguard Preflight" in r_after["result"]["content"][0]["text"]

    assert cli_main(["preflight", "SELECT ORDER_ID FROM ORDERS", "--twin", "--strict"]) == 0
    assert cli_main(["preflight", "SELECT c.CUSTOMER_ID, o.ORDER_ID FROM CUSTOMERS c CROSS JOIN ORDERS o", "--twin"]) == 0
    assert cli_main(["preflight", "SELECT c.CUSTOMER_ID, o.ORDER_ID FROM CUSTOMERS c CROSS JOIN ORDERS o", "--twin", "--strict"]) == 1
    assert cli_main(["preflight", "SELECT * FROM CUSTOMERS", "--twin", "--strict", "--fail-on", "amber"]) == 1
    assert cli_main(["preflight", "SELECT 1", "--twin", "--max-scan-mb", "nan"]) == 2
    capsys.readouterr()
