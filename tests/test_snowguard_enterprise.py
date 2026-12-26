"""Enterprise review acceptance checks (19 checks covering findings 01-16 for v0.6.0)."""

from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import sys
import threading
import types
import urllib.request
from decimal import Decimal
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from snowguard.bootstrap import init_workspace
from snowguard.cli import main as cli_main
from snowguard.client import GuardedSnowflakeClient
from snowguard.config import ConnectionProfile, GuardPolicy, _check_windows_icacls_output
from snowguard.errors import SnowguardError, SnowguardPolicyError, SnowguardSecurityError
from snowguard.mcp_http import create_http_server
from snowguard.mcp_server import INSIGHTS_URI, SnowguardMcpServer
from snowguard.redact import is_pii_column
from snowguard.storage import QueryCache
from snowguard.twin import read_parquet_snapshot

REPO_ROOT = Path(__file__).resolve().parents[1]


@contextlib.contextmanager
def _live_ctx(cur: MagicMock, *, profile: ConnectionProfile | None = None, policy: GuardPolicy | None = None, conn: MagicMock | None = None):
    fake_conn = conn or MagicMock()
    fake_conn.cursor.return_value = cur
    connector = types.SimpleNamespace(connect=MagicMock(return_value=fake_conn))
    pkg = types.ModuleType("snowflake")
    pkg.connector = connector  # type: ignore[attr-defined]
    prof = profile or ConnectionProfile(name="ro", account="org-acct", user="u@example.invalid", role="RO")
    with (
        patch("snowguard.cve_tls._installed_package_version", return_value="4.8.1"),
        patch("snowguard.cve_tls.verify_package_floor", return_value=None),
        patch("snowguard.client.configure_corporate_tls", return_value=(True, "ok")) as mock_tls,
        patch.dict(sys.modules, {"snowflake": pkg, "snowflake.connector": connector}),
        GuardedSnowflakeClient(profile=prof, policy=policy) as client,
    ):
        yield client, mock_tls


# Group 1: Output and storage (checks 01-03)
def test_ent01_row_cell_masking_and_individual_names() -> None:
    with GuardedSnowflakeClient(twin=True) as client:
        res = client.query("SELECT CUSTOMER_ID, CUSTOMER_NAME, CONTACT_EMAIL FROM CUSTOMERS")
    assert res.rows[0]["CONTACT_EMAIL"] == "[REDACTED_PII]"
    assert res.rows[0]["CUSTOMER_NAME"] == "[REDACTED_PII]"
    for meta in ("TABLE_NAME", "COLUMN_NAME", "SCHEMA_NAME", "DATABASE_NAME", "OBJECT_NAME"):
        assert not is_pii_column(meta)


def test_ent02_audit_log_hashes_sql_and_fails_closed(tmp_path: Path) -> None:
    audit = tmp_path / "audit.jsonl"
    with GuardedSnowflakeClient(twin=True, policy=GuardPolicy(max_rows=5, audit_log_path=audit)) as client:
        client.query("SELECT CUSTOMER_ID, CONTACT_EMAIL FROM CUSTOMERS")
        with pytest.raises(SnowguardPolicyError):
            client.query("DROP TABLE CUSTOMERS")
        with pytest.raises(Exception):  # noqa: B017
            client.query("SELECT X FROM MISSING_AUDIT_TBL")
    records = [json.loads(line) for line in audit.read_text(encoding="utf-8").splitlines()]
    assert {"query", "policy_rejected", "query_error"}.issubset({r["event"] for r in records})
    assert all("SELECT CUSTOMER_ID" not in json.dumps(r) and "DROP TABLE" not in json.dumps(r) and "sql_sha256" in r for r in records)
    assert any(r["event"] == "query" and "CONTACT_EMAIL" in r["redacted_columns"] for r in records)
    bad_audit = tmp_path / "audit_is_dir"
    bad_audit.mkdir()
    with (
        GuardedSnowflakeClient(twin=True, policy=GuardPolicy(audit_log_path=bad_audit)) as client,
        pytest.raises(SnowguardSecurityError, match="Audit log write failed"),
    ):
        client.query("SELECT ORDER_ID FROM ORDERS LIMIT 1")


def test_ent03_no_sql_leak_in_mcp_or_cache_and_expired_unlinked_and_0600_modes(tmp_path: Path) -> None:
    email = "alice@example.invalid"
    sql = f"SELECT CUSTOMER_ID, CONTACT_EMAIL FROM CUSTOMERS WHERE CONTACT_EMAIL = '{email}'"
    cache_dir = tmp_path / "cache"
    with GuardedSnowflakeClient(twin=True, cache_dir=cache_dir, cache_ttl_seconds=60) as client:
        res = client.query(sql)
        assert "executed_sql" not in res.to_dict() and email not in res.to_json() and email not in res.executed_sql
        resp = SnowguardMcpServer(client).handle_request({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "snowflake_read_query", "arguments": {"sql": sql}},
        })
        assert resp is not None and email not in resp["result"]["content"][0]["text"]
        assert "executed_sql" not in resp["result"]["content"][0]["text"]
        bound = client.query("SELECT CUSTOMER_ID, CONTACT_EMAIL FROM CUSTOMERS WHERE CONTACT_EMAIL = ?", params=[email])
        assert bound.row_count == 1 and bound.rows[0]["CONTACT_EMAIL"] == "[REDACTED_PII]"
    cache_files = list(cache_dir.glob("*.json"))
    assert cache_files
    for cf in cache_files:
        text = cf.read_text(encoding="utf-8")
        assert email not in text and "executed_sql" not in text
        if os.name != "nt":
            assert stat.S_IMODE(cf.stat().st_mode) == 0o600
    qcache = QueryCache(cache_dir)
    qcache.put(["exp_key"], {"ok": True})
    exp_path = qcache._entry_path(["exp_key"])
    payload = json.loads(exp_path.read_text(encoding="utf-8"))
    payload["saved_at"] = 1.0
    exp_path.write_text(json.dumps(payload), encoding="utf-8")
    assert qcache.get(["exp_key"], 60) is None and not exp_path.exists()

    cur = MagicMock(description=[("CUSTOMER_ID",)], sfqid="01b2c3d4-0000-0001-0000-000000000001")
    cur.fetch_arrow_all.side_effect = RuntimeError("use rows")
    cur.fetchall.return_value = [("CUST-01",)]
    with _live_ctx(cur) as (live, _):
        r_live = live.query("SELECT CUSTOMER_ID FROM CUSTOMERS WHERE CONTACT_EMAIL = ?", params=[email])
    assert r_live.query_id == "01b2c3d4-0000-0001-0000-000000000001"
    assert "%s" in cur.execute.call_args.args[0] and cur.execute.call_args.args[1] == (email,)

    snap_dir, out_csv = tmp_path / "snap", tmp_path / "out.csv"
    old_umask = os.umask(0o022)
    try:
        with GuardedSnowflakeClient(twin=True) as client:
            snap_csv = client.snapshot("CUSTOMERS", snap_dir, name="cust_csv", fmt="csv")
            snap_pq = client.snapshot("CUSTOMERS", snap_dir, name="cust_pq", fmt="parquet")
        assert cli_main(["query", "--twin", "--format", "csv", "--out", str(out_csv), "SELECT ORDER_ID FROM ORDERS LIMIT 2"]) == 0
    finally:
        os.umask(old_umask)
    if os.name != "nt":
        for p in (Path(snap_csv["path"]), Path(snap_pq["path"]), Path(snap_csv["manifest"]), out_csv):
            assert stat.S_IMODE(p.stat().st_mode) == 0o600
        assert stat.S_IMODE(snap_dir.stat().st_mode) == 0o700


# Group 2: Routing and setup (checks 04-06)
def test_ent04_twin_dir_implies_local_and_mixed_flags_rejected(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    data_dir = tmp_path / "local_data"
    data_dir.mkdir()
    (data_dir / "items.csv").write_text("ITEM_ID,QTY\nI1,5\n", encoding="utf-8")
    conn_toml = tmp_path / "connections.toml"
    conn_toml.write_text('[only]\naccount="org-acct"\nuser="u@example.invalid"\nrole="RO"\n', encoding="utf-8")
    with (
        patch.dict(os.environ, {"SNOWFLAKE_CONNECTIONS_FILE": str(conn_toml)}),
        patch.object(GuardedSnowflakeClient, "_execute_live", side_effect=AssertionError("Must not route live")),
    ):
        assert cli_main(["query", "--twin-dir", str(data_dir), "--format", "json", "SELECT ITEM_ID FROM ITEMS"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["backend"].startswith("twin:") and out["row_count"] == 1
    with pytest.raises(SnowguardError, match="Ambiguous target"):
        GuardedSnowflakeClient(profile="only", connections_file=conn_toml, twin=data_dir)
    assert cli_main(["query", "--twin-dir", str(data_dir), "--profile", "only", "SELECT 1"]) == 2
    capsys.readouterr()


def test_ent05_no_snow_sql_fallback_and_shell_permissions_opt_in(tmp_path: Path) -> None:
    assert "snow sql" not in (REPO_ROOT / "skills" / "snowflake-safe-query" / "SKILL.md").read_text(encoding="utf-8")
    ws = tmp_path / "ws"
    ws.mkdir()
    init_workspace(ws, target="all", profile="pilot_ro")
    for rel in ("CLAUDE.md", ".claude/skills/snowflake-safe-query/SKILL.md", ".github/copilot-instructions.md"):
        text = (ws / rel).read_text(encoding="utf-8")
        assert "snow sql" not in text and "4.7.1" not in text
    assert json.loads((ws / ".claude/settings.json").read_text(encoding="utf-8"))["permissions"]["allow"] == []
    init_workspace(ws, target="claude", profile="pilot_ro", runner="snowguard", allow_shell=True)
    opted = json.loads((ws / ".claude/settings.json").read_text(encoding="utf-8"))["permissions"]["allow"]
    assert "Bash(snowguard query --profile pilot_ro *)" in opted and "Bash(snowguard query *)" not in opted


def test_ent06_gitignore_excludes_snowguard_snapshots_and_cache(tmp_path: Path) -> None:
    assert ".snowguard/" in [s.strip() for s in (REPO_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()]
    ws = tmp_path / "gi_ws"
    ws.mkdir()
    init_workspace(ws, target="claude", profile="ro")
    lines = [s.strip() for s in (ws / ".gitignore").read_text(encoding="utf-8").splitlines()]
    assert {".snowguard/", ".snowguard/twin/", ".snowguard/cache/"}.issubset(lines)


# Group 3: Analytical results (checks 07-10)
def test_ent07_exact_18_digit_decimal_preserved_in_rows_arrow_parquet_and_csv(tmp_path: Path) -> None:
    import pyarrow as pa

    with GuardedSnowflakeClient(twin=True) as client:
        res = client.query("SELECT CAST('1234567890123456.78' AS DECIMAL(18,2)) AS VAL")
        val = res.rows[0]["VAL"]
        assert isinstance(val, Decimal) and val == Decimal("1234567890123456.78")
        assert pa.types.is_decimal(res.to_arrow().schema.field("VAL").type)
        assert "1234567890123456.78" in res.to_safe_csv()
        assert "\n-12.34\n" in client.query("SELECT CAST('-12.34' AS DECIMAL(10,2)) AS N").to_safe_csv()
        snap = client.snapshot("SELECT CAST('1234567890123456.78' AS DECIMAL(18,2)) AS VAL", tmp_path / "dec", fmt="parquet")
    assert read_parquet_snapshot(Path(snap["path"]))[0]["VAL"] == Decimal("1234567890123456.78")


def test_ent08_decimal_encoded_losslessly_in_json() -> None:
    with GuardedSnowflakeClient(twin=True) as client:
        res = client.query("SELECT CAST('1234567890123456.78' AS DECIMAL(18,2)) AS VAL")
    assert json.loads(res.to_json())["rows"][0]["VAL"] == "1234567890123456.78"


def test_ent09_policy_limit_n_plus_1_vs_user_limit_and_first_row_byte_budget(tmp_path: Path) -> None:
    with GuardedSnowflakeClient(twin=True, policy=GuardPolicy(max_rows=3)) as client:
        pol_res = client.query("SELECT ORDER_ID FROM ORDERS")
        assert pol_res.row_count == 3 and pol_res.truncated is True and pol_res.completeness == "truncated_rows"
        assert "Incomplete result (truncated_rows)" in pol_res.to_markdown_table()
        snap = client.snapshot("ORDERS", tmp_path / "lim_snap", fmt="csv", max_rows=3)
        entry = json.loads(Path(snap["manifest"]).read_text(encoding="utf-8"))["datasets"]["orders"]
        assert entry["truncated"] is True and entry["completeness"] == "truncated_rows"
    with GuardedSnowflakeClient(twin=True, policy=GuardPolicy(max_rows=20)) as client:
        usr_res = client.query("SELECT ORDER_ID FROM ORDERS LIMIT 3")
        assert usr_res.row_count == 3 and usr_res.truncated is False and usr_res.completeness == "user_limited"
    with GuardedSnowflakeClient(twin=True, policy=GuardPolicy(max_rows=100, max_result_bytes=64)) as client:
        byte_res = client.query("SELECT ORDER_ID, CUSTOMER_ID, REGION, CHANNEL, ORDER_DATE, AMOUNT FROM ORDERS")
        assert byte_res.row_count == 0 and byte_res.truncated is True and byte_res.completeness == "truncated_bytes"
        assert "truncated_bytes" in byte_res.to_markdown_table()
    cur = MagicMock(description=[("ORDER_ID",)])
    cur.fetch_arrow_all.side_effect = RuntimeError("use rows")
    cur.fetchmany.side_effect = [[("O1",), ("O2",), ("O3",), ("O4",)], []]
    with _live_ctx(cur, policy=GuardPolicy(max_rows=3)) as (live, _):
        r_live = live.query("SELECT ORDER_ID FROM ORDERS")
    assert r_live.row_count == 3 and r_live.truncated is True and cur.fetchmany.call_args.args[0] == 4


def test_ent10_duplicate_column_labels_disambiguated() -> None:
    for prefer_sqlite in (True, False):
        with GuardedSnowflakeClient(twin=True, prefer_sqlite_twin=prefer_sqlite) as client:
            res = client.query("SELECT 1 AS TOTAL, 2 AS TOTAL")
            assert res.columns == ["TOTAL", "TOTAL_2"] and res.rows == [{"TOTAL": 1, "TOTAL_2": 2}]
    cur = MagicMock(description=[("TOTAL",), ("TOTAL",)])
    cur.fetch_arrow_all.side_effect = RuntimeError("use rows")
    cur.fetchall.return_value = [(1, 2)]
    with _live_ctx(cur) as (live, _):
        r_live = live.query("SELECT 1 AS TOTAL, 2 AS TOTAL")
    assert r_live.columns == ["TOTAL", "TOTAL_2"] and r_live.rows == [{"TOTAL": 1, "TOTAL_2": 2}]


# Group 4: Mocked metadata (checks 11-14)
def test_ent11_schema_only_show_columns_is_scoped_and_checks_all_exclusions() -> None:
    cur = MagicMock(description=[("database_name",), ("schema_name",), ("table_name",), ("column_name",), ("data_type",)])
    cur.fetch_arrow_all.side_effect = RuntimeError("use rows")
    cur.fetchall.return_value = [
        ("ANALYTICS", "PUBLIC", "ORDERS", "ORDER_ID", "VARCHAR"),
        ("SNOWFLAKE", "PUBLIC", "SECRET", "ID", "VARCHAR"),
        ("ANALYTICS", "TMP", "STAGE", "ID", "VARCHAR"),
        ("ANALYTICS", "PUBLIC", "BLOCKED_TBL", "ID", "VARCHAR"),
    ]
    with _live_ctx(cur, policy=GuardPolicy(exclude_tables=("BLOCKED_TBL",))) as (live, _):
        pack = live.schema_pack(schema="PUBLIC")
    assert cur.execute.call_args.args[0] == "SHOW COLUMNS IN SCHEMA PUBLIC"
    assert list(pack["tables"]) == ["ANALYTICS.PUBLIC.ORDERS"]


def test_ent12_show_columns_preserves_qualified_tables_across_schemas() -> None:
    cur = MagicMock(description=[("database_name",), ("schema_name",), ("table_name",), ("column_name",), ("data_type",)])
    cur.fetch_arrow_all.side_effect = RuntimeError("use rows")
    cur.fetchall.return_value = [
        ("ANALYTICS", "NORTH", "TOTALS", "NORTH_AMT", "NUMBER"),
        ("ANALYTICS", "SOUTH", "TOTALS", "SOUTH_AMT", "NUMBER"),
    ]
    prof = ConnectionProfile(name="ro", account="org-acct", user="u@example.invalid", role="RO", database="ANALYTICS")
    with _live_ctx(cur, profile=prof) as (live, _):
        pack = live.schema_pack(database="ANALYTICS")
    assert set(pack["tables"]) == {"ANALYTICS.NORTH.TOTALS", "ANALYTICS.SOUTH.TOTALS"}
    assert [c["name"] for c in pack["tables"]["ANALYTICS.NORTH.TOTALS"]] == ["NORTH_AMT"]
    assert [c["name"] for c in pack["tables"]["ANALYTICS.SOUTH.TOTALS"]] == ["SOUTH_AMT"]


def test_ent13_unavailable_explain_is_unknown_and_not_cost_safe_and_keeps_policy() -> None:
    with GuardedSnowflakeClient(twin=True, policy=GuardPolicy(block_select_star=True, exclude_tables=("RESTRICTED_TBL",))) as client:
        missing = client.explain("SELECT A FROM MISSING_TABLE_XYZ")
        assert missing["status"] == "unknown" and missing["cost_safe"] is False
        with pytest.raises(SnowguardPolicyError, match="SELECT \\*"):
            client.explain("SELECT * FROM ORDERS")
        with pytest.raises(SnowguardPolicyError, match="excluded table"):
            client.explain("SELECT A FROM RESTRICTED_TBL")
    assert cli_main(["explain", "--twin", "--strict", "SELECT A FROM MISSING_TABLE_XYZ"]) == 1
    cur = MagicMock(description=[("EXPLAIN_JSON",)])
    cur.fetch_arrow_all.side_effect = RuntimeError("use rows")
    cur.fetchall.return_value = []
    with _live_ctx(cur) as (live, _):
        empty_exp = live.explain("SELECT ORDER_ID FROM ORDERS")
    assert empty_exp["status"] == "unknown" and empty_exp["cost_safe"] is False


def test_ent14_preflight_and_metadata_audit_coverage(tmp_path: Path) -> None:
    audit = tmp_path / "meta_audit.jsonl"
    with GuardedSnowflakeClient(twin=True, policy=GuardPolicy(audit_log_path=audit)) as client:
        client.schema_pack(max_tables=5)
        client.explain("SELECT ORDER_ID FROM ORDERS WHERE ORDER_DATE >= '2026-01-01'")
        client.snapshot("ORDERS", tmp_path / "snap", fmt="csv", max_rows=2)
    events = {json.loads(line)["event"] for line in audit.read_text(encoding="utf-8").splitlines()}
    assert {"schema_pack", "explain", "snapshot", "query"}.issubset(events)


# Group 5: Local MCP & enterprise operations (checks 15-19)
def test_ent15_stdio_mcp_recovers_from_sqlite_error_and_answers_next_ping() -> None:
    with GuardedSnowflakeClient(twin=True, prefer_sqlite_twin=True) as client:
        reqs = [
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "snowflake_read_query", "arguments": {"sql": "SELECT X FROM NO_SUCH_TBL"}}},
            {"jsonrpc": "2.0", "id": 2, "method": "ping", "params": {}},
        ]
        out_buf = io.StringIO()
        assert SnowguardMcpServer(client).serve_stdio(inp=io.StringIO("\n".join(json.dumps(r) for r in reqs) + "\n"), out=out_buf) == 0
    resps = [json.loads(line) for line in out_buf.getvalue().splitlines() if line.strip()]
    err_payload = json.loads(resps[0]["result"]["content"][0]["text"])
    assert len(resps) == 2 and resps[0]["result"]["isError"] is True and err_payload["correlation_id"]
    assert resps[1]["id"] == 2 and resps[1]["result"] == {}


def test_ent16_http_mcp_sqlite_cross_thread_reads_succeed() -> None:
    token = "tok_test_enterprise_123456"
    with GuardedSnowflakeClient(twin=True, prefer_sqlite_twin=True) as client:
        httpd = create_http_server(SnowguardMcpServer(client), host="127.0.0.1", port=0, auth_token=token)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "snowflake_read_query", "arguments": {"sql": "SELECT ORDER_ID FROM ORDERS LIMIT 2"}}}).encode("utf-8")
            req = urllib.request.Request(f"http://127.0.0.1:{httpd.server_address[1]}/mcp", data=body, method="POST", headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=5) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            assert data["result"]["isError"] is False and json.loads(data["result"]["content"][0]["text"])["row_count"] == 2
        finally:
            httpd.shutdown()
            httpd.server_close()
            thread.join(timeout=3)


def test_ent17_live_identity_secondary_roles_and_ocsp_defaults() -> None:
    prof = ConnectionProfile(name="ro", account="org-acct", user="u@example.invalid", role="ANALYST_RO", inject_os_truststore=False)
    assert prof.to_connect_params()["ocsp_fail_open"] is False
    bad_conn = MagicMock(account="org-acct", user="u@example.invalid", role="ACCOUNTADMIN", warehouse=None, session_id=12345)
    with _live_ctx(MagicMock(), profile=prof, conn=bad_conn) as (live, mock_tls), pytest.raises(SnowguardSecurityError, match="ACCOUNTADMIN"):
        live._connect_live()
    mock_tls.assert_not_called()
    bad_conn.close.assert_called_once()
    ok_cur = MagicMock()
    ok_cur.fetchone.return_value = ("org-acct", "u@example.invalid", "ANALYST_RO", "WH_XS", '{"roles":"","value":"NONE"}')
    ok_conn = MagicMock(account="org-acct", user="u@example.invalid", role="ANALYST_RO", warehouse=None, session_id=99)
    with _live_ctx(ok_cur, profile=prof, conn=ok_conn) as (live2, _):
        live2._connect_live()
    assert "USE SECONDARY ROLES NONE" in ok_cur.execute.call_args_list[0].args[0]


def test_ent18_mcp_memo_annotation_scrubbing_and_redacted_doctor() -> None:
    with GuardedSnowflakeClient(twin=True) as client:
        server = SnowguardMcpServer(client)
        tools = {t["name"]: t for t in server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]}
        assert tools["snowflake_append_insight"]["annotations"]["readOnlyHint"] is False
        server.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "snowflake_append_insight", "arguments": {"insight": "Email alice@example.invalid"}}})
        memo = server.handle_request({"jsonrpc": "2.0", "id": 3, "method": "resources/read", "params": {"uri": INSIGHTS_URI}})
        assert "alice@example.invalid" not in memo["result"]["contents"][0]["text"]
        with patch.dict(os.environ, {"HTTPS_PROXY": "http://proxy.corp.internal:8080", "NO_PROXY": ".corp.internal,localhost"}):
            doc = server._doctor_payload()
        for key in ("proxy_url", "no_proxy", "connections_file", "scanned_installs"):
            assert key not in doc
        assert doc["proxy_configured"] is True and "connector_installed" in doc


def test_ent19_windows_icacls_acl_warnings_and_doctor_readiness(capsys: pytest.CaptureFixture[str]) -> None:
    assert len(_check_windows_icacls_output(Path("C:\\cfg\\connections.toml"), "C:\\cfg\\connections.toml BUILTIN\\Users:(RX)\nEveryone:(R)\n")) == 2
    assert _check_windows_icacls_output(Path("C:\\cfg\\connections.toml"), "C:\\cfg\\connections.toml CORP\\alice:(F)\n") == []
    with patch("snowguard.doctor._connector_status", return_value=(None, True)):
        assert cli_main(["doctor", "--json"]) == 0
    rep = json.loads(capsys.readouterr().out)
    assert rep["connector_installed"] is False and rep["readiness"] == "offline_only"
