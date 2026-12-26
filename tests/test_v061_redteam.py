"""Regression tests locking all 12 zero-context red-team findings closed in snowguard v0.6.1."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from snowguard.audit import deduplicate_columns, write_private_text
from snowguard.cli import build_parser
from snowguard.cli import main as cli_main
from snowguard.client import GuardedSnowflakeClient
from snowguard.config import GuardPolicy, load_connections_toml
from snowguard.cve_tls import ensure_sso_loopback_no_proxy, validate_tls_connect_kwargs
from snowguard.doctor import build_cli_doctor_report
from snowguard.errors import SnowguardError, SnowguardPolicyError, SnowguardSecurityError
from snowguard.ide_hook import evaluate_tool_event, run_hook_cli
from snowguard.mcp_server import SnowguardMcpServer
from snowguard.redact import (
    find_pii_tainted_projections,
    neutralize_csv_cell,
    redact_rows,
    scrub_text_pii,
)
from snowguard.semantic import rank_tables_by_search
from snowguard.session import _account_matches, execute_live_bounded, translate_qmark_to_pyformat
from snowguard.sql_guard import enforce_sql_policy
from snowguard.storage import QueryCache
from snowguard.twin import read_parquet_snapshot


def test_rt01_pyformat_escaping_and_param_count_fail_closed() -> None:
    sql_like, count = translate_qmark_to_pyformat(
        "SELECT ORDER_ID FROM ORDERS WHERE REGION = ? AND CHANNEL LIKE '%API%' // note?"
    )
    assert count == 1 and "'%%API%%'" in sql_like and "// note?" in sql_like

    cur = MagicMock()
    conn = MagicMock()
    conn.cursor.return_value = cur
    with pytest.raises(SnowguardError, match="Parameter count mismatch"):
        execute_live_bounded(conn, "SELECT ORDER_ID FROM ORDERS WHERE CHANNEL LIKE '%s'", params=["INJECT"])


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT u.LOGIN_NAME FROM ORDERS o, SNOWFLAKE.ACCOUNT_USAGE.USERS u",
        "SELECT p.SALARY FROM ORDERS o, SECRET_PAYROLL p",
        "SELECT c.$1 FROM ORDERS o, @my_internal_stage c",
        "SELECT ORDER_ID FROM TABLE(SNOWFLAKE.INFORMATION_SCHEMA.QUERY_HISTORY())",
        "SELECT ORDER_ID FROM IDENTIFIER('SNOWFLAKE.ACCOUNT_USAGE.USERS')",
        "SHOW COLUMNS IN SNOWFLAKE.ACCOUNT_USAGE.USERS",
        "DESCRIBE SECRET PROD_API_SECRET",
        "DESCRIBE USER ALICE",
    ],
)
def test_rt02_object_exclusions_stages_identifier_and_describe_blocked(sql: str) -> None:
    pol = GuardPolicy(exclude_tables=("SECRET_PAYROLL",))
    with pytest.raises(SnowguardPolicyError):
        enforce_sql_policy(sql, pol)


def test_rt03_hook_abbrevs_secret_boundaries_config_toml_and_fail_closed(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        build_parser().parse_args(["query", "--twin", "--no-r", "SELECT 1"])
    with pytest.raises(SystemExit):
        build_parser().parse_args(["query", "--twin", "--ou", "x.csv", "SELECT 1"])
    for event in (
        {"toolName": "Bash", "toolInput": {"command": 'snowguard query --twin --no-r --ou dump.csv "SELECT 1"'}},
        {"toolName": "Bash", "toolInput": {"command": "snowguard check-sql @.env"}},
        {"toolName": "Bash", "toolInput": {"command": "snowguard profiles --connections-file=connections.toml"}},
        {"toolName": "Read", "toolInput": {"file_path": "/home/alice/.config/snowflake/config.toml"}},
        {"toolName": "Bash", "toolInput": {"command": 'snowguard query --twin "SELECT 1"\nwhoami'}},
        {"toolName": "Bash", "toolInput": {"command": "python -m snowguard.cli snapshot ORDERS"}},
        {"toolName": "Bash", "toolInput": {"command": "snowguard query --profile ro --profile admin SELECT 1"}},
    ):
        allowed, _ = evaluate_tool_event(event)
        assert allowed is False, event
    code_cl, _, err_cl = run_hook_cli("{not-json", fmt="claude")
    assert code_cl == 2 and "malformed" in err_cl
    _, out_vs, _ = run_hook_cli("[]", fmt="vscode")
    assert json.loads(out_vs)["permissionDecision"] == "deny"
    env_file = tmp_path / ".env"
    env_file.write_text("SECRET=1\n", encoding="utf-8")
    assert cli_main(["check-sql", f"@{env_file}"]) == 2


def test_rt04_variant_json_strings_block_star_cte_cols_and_truncated_pem() -> None:
    payload = '{"CUSTOMER_NAME": "Jane \\"VIP\\" Doe", "STREET_ADDRESS": "742 Evergreen", "DOB": "1985-04-12", "SALARY": 185000}'
    rows, _ = redact_rows(["V"], [{"V": payload}])
    parsed = json.loads(rows[0]["V"])
    assert parsed["CUSTOMER_NAME"] == "[REDACTED_PII]"
    assert parsed["STREET_ADDRESS"] == "[REDACTED_PII]"
    assert parsed["DOB"] == "[REDACTED_PII]"
    assert parsed["SALARY"] == "[REDACTED_PII]"

    strict = GuardPolicy(block_select_star=True)
    for bad in (
        "SELECT OBJECT_CONSTRUCT(*) FROM CUSTOMERS",
        "SELECT TOP 50 * FROM CUSTOMERS",
        "SELECT ORDER_ID FROM ORDERS WHERE 1=0 UNION ALL SELECT * FROM ORDERS",
    ):
        with pytest.raises(SnowguardPolicyError, match="SELECT \\*"):
            enforce_sql_policy(bad, strict)

    with GuardedSnowflakeClient(twin=True) as client:
        res = client.query(
            "WITH c(cid, cname, em) AS (SELECT CUSTOMER_ID, CUSTOMER_NAME, REPLACE(CONTACT_EMAIL, '@', ' [at] ') FROM CUSTOMERS) "
            "SELECT cid, cname, em FROM c"
        )
    assert res.rows[0]["cname"] == "[REDACTED_PII]" and res.rows[0]["em"] == "[REDACTED_PII]"

    _, tainted_a = find_pii_tainted_projections("SELECT PUBLIC.ORDERS.*, CONTACT_EMAIL AS E FROM ORDERS")
    assert "E" in tainted_a
    t_pos, _ = find_pii_tainted_projections("SELECT $2 FROM CUSTOMERS")
    assert 0 in t_pos

    pem = "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA1234567890SECRET"
    assert "MIIEpA" not in scrub_text_pii(pem)


def test_rt05_trailing_line_comment_limit_and_leading_whitespace() -> None:
    safe = enforce_sql_policy("SELECT ORDER_ID FROM ORDERS -- note\n;", GuardPolicy(max_rows=3))
    assert safe.endswith("\nLIMIT 3")
    with GuardedSnowflakeClient(twin=True, policy=GuardPolicy(max_rows=3)) as client:
        r = client.query("SELECT ORDER_ID FROM ORDERS -- trailing note\n;")
        assert r.row_count == 3 and r.truncated is True
    with GuardedSnowflakeClient(twin=True, policy=GuardPolicy(max_rows=200)) as client:
        r2 = client.query("\n  SELECT ORDER_ID FROM ORDERS LIMIT 200")
        assert r2.row_count == 12


def test_rt06_account_match_toml_overrides_and_doctor_security_errors(tmp_path: Path) -> None:
    assert _account_matches("a", "org-acct") is False
    assert _account_matches("acct", "org-acct") is True
    assert _account_matches("", "org-acct") is False
    with pytest.raises(SnowguardSecurityError, match="ocsp_fail_open"):
        validate_tls_connect_kwargs({"ocsp_fail_open": True})

    bad_toml = tmp_path / "connections.toml"
    bad_toml.write_text('[ro]\naccount="org-acct"\nuser="u@example.invalid"\npassword="PlainSecret!"\n', encoding="utf-8")
    with pytest.raises(SnowguardSecurityError, match="plaintext"):
        load_connections_toml(bad_toml)
    report, all_safe = build_cli_doctor_report(scan_roots=[], connections_file=bad_toml)
    assert all_safe is False and report["config_errors"]


def test_rt07_cache_purge_ignores_unrelated_json_files(tmp_path: Path) -> None:
    twin_dir = tmp_path / "twin"
    twin_dir.mkdir()
    manifest = twin_dir / "manifest.json"
    manifest.write_text('{"datasets": {}}', encoding="utf-8")
    cache = QueryCache(twin_dir)
    assert cache.purge_expired(60) == 0
    assert manifest.exists()
    cache.put(["k1"], {"ok": True})
    assert cache.get(["k1"], 60) == {"ok": True}
    assert manifest.exists()


def test_rt08_metadata_not_truncated_and_unicode_search() -> None:
    from snowguard.config import ConnectionProfile

    assert rank_tables_by_search({"ORDERS": [{"name": "ORDER_ID", "type": "VARCHAR"}]}, "売上", 25) == {}
    cur = MagicMock(description=[("name",)])
    cur.fetch_arrow_all.side_effect = RuntimeError("rows")
    cur.fetchall.return_value = [(f"TBL_{i}",) for i in range(150)]
    conn = MagicMock()
    conn.cursor.return_value = cur
    prof = ConnectionProfile(name="ro", account="org-acct", user="u@example.invalid", role="RO")
    fake_conn_mod = type("C", (), {"connect": lambda **_: conn})
    with (
        patch("snowguard.cve_tls._installed_package_version", return_value="4.8.1"),
        patch("snowguard.cve_tls.verify_package_floor", return_value=None),
        patch("snowguard.client.configure_corporate_tls", return_value=(True, "ok")),
        patch.dict("sys.modules", {"snowflake": type("S", (), {"connector": fake_conn_mod}), "snowflake.connector": fake_conn_mod}),
        GuardedSnowflakeClient(profile=prof, policy=GuardPolicy(max_rows=100)) as live,
    ):
        assert len(live.list_objects("tables")) == 150


def test_rt09_zero_row_parquet_case_dedup_and_cp1252_csv(tmp_path: Path) -> None:
    assert deduplicate_columns(["total", "TOTAL"]) == ["total", "TOTAL_2"]
    snap_dir = tmp_path / "empty_pq"
    with GuardedSnowflakeClient(twin=True) as client:
        snap = client.snapshot("SELECT ORDER_ID, AMOUNT FROM ORDERS WHERE 1=0", snap_dir, fmt="parquet")
    assert read_parquet_snapshot(Path(snap["path"])) == []
    with GuardedSnowflakeClient(twin=snap_dir) as mounted:
        assert mounted.query("SELECT ORDER_ID FROM QUERY_SNAPSHOT").row_count == 0

    csv_dir = tmp_path / "csvs"
    csv_dir.mkdir()
    (csv_dir / "eu.csv").write_bytes("Order ID,Order-ID,Note\n1,2,Pris 10€\n".encode("cp1252"))
    with GuardedSnowflakeClient(twin=csv_dir, prefer_sqlite_twin=True) as sqlite_twin:
        res = sqlite_twin.query("SELECT ORDER_ID, ORDER_ID_2, NOTE FROM EU")
    assert res.row_count == 1 and "10€" in res.rows[0]["NOTE"]


def test_rt10_existing_dir_mode_not_mutated(tmp_path: Path) -> None:
    shared = tmp_path / "shared"
    shared.mkdir(mode=0o755)
    before = stat.S_IMODE(shared.stat().st_mode)
    out = shared / "data.csv"
    write_private_text(out, "A\n1\n")
    if os.name != "nt":
        assert stat.S_IMODE(shared.stat().st_mode) == before
        assert stat.S_IMODE(out.stat().st_mode) == 0o600


def test_rt11_no_proxy_wildcard_preserved() -> None:
    with patch.dict(os.environ, {"NO_PROXY": "*"}):
        assert ensure_sso_loopback_no_proxy() == "*"


def test_rt12_csv_lf_pipe_neutralized_and_jsonrpc_list_params() -> None:
    assert neutralize_csv_cell('\n=HYPERLINK("http://evil.invalid")').startswith("'")
    assert neutralize_csv_cell("  +1+1").startswith("'")
    assert neutralize_csv_cell("|cmd").startswith("'")
    with GuardedSnowflakeClient(twin=True) as client:
        resp = SnowguardMcpServer(client).handle_request(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": []}
        )
    assert resp is not None and resp["error"]["code"] == -32602
