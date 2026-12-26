"""Tests for v0.3.0 triangulation upgrades: token_file_path PAT, Semantic Views, and schema search."""

from __future__ import annotations

import json
import os
import sys
import types
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from snowguard.bootstrap import init_workspace
from snowguard.cli import main as cli_main
from snowguard.client import GuardedSnowflakeClient
from snowguard.config import (
    ConnectionProfile,
    GuardPolicy,
    check_connections_file_permissions,
    load_connections_toml,
)
from snowguard.errors import SnowguardPolicyError, SnowguardSecurityError
from snowguard.ide_hook import run_hook_cli
from snowguard.mcp_server import SnowguardMcpServer
from snowguard.sql_guard import analyze_sql, enforce_sql_policy


def test_pat_token_file_path_permissions_hook_and_env_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tok_file = tmp_path / "pat.token"
    tok_file.write_text("  fake-pat-value-for-unit-test  \n", encoding="utf-8")
    conn_file = tmp_path / "connections.toml"
    conn_file.write_text(
        f'[service_pat]\n'
        f'account = "org-acct"\n'
        f'user = "svc_user"\n'
        f'authenticator = "PROGRAMMATIC_ACCESS_TOKEN"\n'
        f'token_file_path = "{tok_file.as_posix()}"\n',
        encoding="utf-8",
    )
    if os.name != "nt":
        conn_file.chmod(0o600)
        tok_file.chmod(0o644)
        warns = check_connections_file_permissions(conn_file)
        assert any("pat.token" in w and "chmod 600" in w for w in warns)

    profiles = load_connections_toml(conn_file)
    params = profiles["service_pat"].to_connect_params()
    assert params["authenticator"] == "PROGRAMMATIC_ACCESS_TOKEN"
    assert params["token_file_path"] == str(tok_file)

    # Reject inline token, missing token_file_path, and empty token file.
    bad_pat = ConnectionProfile(
        name="bad", account="org-acct", user="svc", authenticator="PROGRAMMATIC_ACCESS_TOKEN"
    )
    with pytest.raises(SnowguardSecurityError, match="requires token_file_path"):
        bad_pat.to_connect_params()

    missing_pat = ConnectionProfile(
        name="miss", account="org-acct", user="svc", token_file_path=tmp_path / "missing.token"
    )
    with pytest.raises(FileNotFoundError, match="Token file not found"):
        missing_pat.to_connect_params()

    empty_tok = tmp_path / "empty.token"
    empty_tok.write_text("   \n", encoding="utf-8")
    with pytest.raises(SnowguardSecurityError, match="Token file is empty"):
        ConnectionProfile(name="emp", account="a", user="u", token_file_path=empty_tok).to_connect_params()

    # Hook blocks *.token reads/shell/git-add-f while permitting *.token.example.
    for ev in (
        {"toolName": "Read", "toolArgs": {"file_path": "secrets/pat.token"}},
        {"toolName": "bash", "toolArgs": {"command": "cat pat.token"}},
        {"toolName": "bash", "toolArgs": {"command": "git add -f pat.token"}},
    ):
        _, out_vs, _ = run_hook_cli(json.dumps(ev), fmt="vscode")
        assert json.loads(out_vs)["permissionDecision"] == "deny"
    _, out_ok, _ = run_hook_cli(
        json.dumps({"toolName": "Read", "toolArgs": {"file_path": "pat.token.example"}}),
        fmt="vscode",
    )
    assert out_ok == ""

    ws = tmp_path / "repo"
    ws.mkdir()
    init_workspace(ws, target="claude", profile="service_pat")
    assert "*.token" in (ws / ".gitignore").read_text(encoding="utf-8")

    # SNOWFLAKE_DEFAULT_CONNECTION_NAME resolves when profile=None.
    monkeypatch.setenv("SNOWFLAKE_DEFAULT_CONNECTION_NAME", "service_pat")
    with GuardedSnowflakeClient(connections_file=conn_file) as client:
        assert client.backend_name == "snowflake:service_pat"


def test_semantic_views_discovery_describe_exclusions_and_sg002_exemption(tmp_path: Path) -> None:
    sv_sql = "SELECT * FROM SEMANTIC_VIEW(SALES_SV DIMENSIONS customer.region METRICS orders.revenue)"
    assert not any(f.rule_id == "SG002" for f in analyze_sql(sv_sql))
    strict_policy = GuardPolicy(block_select_star=True, max_rows=50)
    assert enforce_sql_policy(sv_sql, strict_policy).endswith("LIMIT 50")

    with pytest.raises(SnowguardPolicyError, match="excluded database"):
        enforce_sql_policy("DESCRIBE SEMANTIC VIEW SNOWFLAKE.ACCOUNT_USAGE.SV", GuardPolicy())
    with pytest.raises(SnowguardPolicyError, match="excluded database"):
        enforce_sql_policy(
            "SELECT * FROM SEMANTIC_VIEW(SNOWFLAKE.ACCOUNT_USAGE.SV METRICS orders.cnt)",
            GuardPolicy(),
        )

    # Local twin semantic view fixture (<name>.semantic.json) + CSV view/table mount.
    (tmp_path / "orders_csv.csv").write_text("ORDER_ID,AMOUNT\nO1,10\n", encoding="utf-8")
    (tmp_path / "sales_sv.semantic.json").write_text(
        json.dumps([
            {"object_kind": "DIMENSION", "object_name": "REGION", "property": "EXPR", "property_value": "orders.region"},
            {"object_kind": "DIMENSION", "object_name": "CONTACT_EMAIL", "property": "EXPR", "property_value": "cust.email"},
        ]),
        encoding="utf-8",
    )
    with GuardedSnowflakeClient(twin=tmp_path) as client:
        assert client.list_objects("semantic_views") == ["SALES_SV"]
        assert "ORDERS_CSV" in client.list_objects("tables")
        assert isinstance(client.list_objects("views"), list)
        server = SnowguardMcpServer(client)
        r_list = server.handle_request(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "snowflake_list_objects", "arguments": {"kind": "semantic_views"}}}
        )
        assert json.loads(r_list["result"]["content"][0]["text"])["objects"] == ["SALES_SV"]  # type: ignore[index]
        r_desc = server.handle_request(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "snowflake_describe_table", "arguments": {"table_name": "SALES_SV", "object_kind": "semantic_view"}}}
        )
        entries = json.loads(r_desc["result"]["content"][0]["text"])["entries"]  # type: ignore[index]
        assert entries[0]["pii_redacted"] is False
        assert entries[1]["pii_redacted"] is True

    # Mocked live Snowflake SHOW VIEWS, SHOW TERSE SEMANTIC VIEWS, DESCRIBE SEMANTIC VIEW.
    fake_cur = MagicMock()
    fake_cur.fetch_arrow_all.side_effect = RuntimeError("use rows")
    fake_cur.description = [("name",)]
    fake_cur.fetchall.side_effect = [[("V_REVENUE",)], [("SALES_SV",)]]
    fake_conn = MagicMock()
    fake_conn.cursor.return_value = fake_cur
    fake_connector = types.SimpleNamespace(connect=MagicMock(return_value=fake_conn))
    fake_sf_pkg = types.ModuleType("snowflake")
    fake_sf_pkg.connector = fake_connector  # type: ignore[attr-defined]
    profile = ConnectionProfile(name="ro", account="org-acct", user="u@example.invalid")
    with (
        patch("snowguard.cve_tls._installed_package_version", return_value="4.8.1"),
        patch("snowguard.cve_tls.verify_package_floor", return_value=None),
        patch("snowguard.client.configure_corporate_tls", return_value=(True, "ok")),
        patch.dict(sys.modules, {"snowflake": fake_sf_pkg, "snowflake.connector": fake_connector}),
        GuardedSnowflakeClient(profile=profile) as client,
    ):
        assert client.list_objects("views", database="DB", schema="SCH") == ["V_REVENUE"]
        assert client.list_objects("semantic_views", database="DB", schema="SCH") == ["SALES_SV"]
    assert "SHOW VIEWS IN DB.SCH" in fake_cur.execute.call_args_list[0].args[0]
    assert "SHOW TERSE SEMANTIC VIEWS IN SCHEMA DB.SCH" in fake_cur.execute.call_args_list[1].args[0]


def test_schema_pack_keyword_search_and_comments(capsys: pytest.CaptureFixture[str]) -> None:
    with GuardedSnowflakeClient(twin=True) as client:
        pack = client.schema_pack(search="iban")
        assert pack["table_count"] == 1
        assert "CUSTOMERS" in pack["tables"]
        server = SnowguardMcpServer(client)
        r_mcp = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "snowflake_schema_pack", "arguments": {"search": "orders"}},
            }
        )
        assert "ORDERS" in r_mcp["result"]["content"][0]["text"]  # type: ignore[index]

    assert cli_main(["schema-pack", "--twin", "--search", "iban", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["table_count"] == 1

    # Mocked live SHOW COLUMNS with column comment ranking.
    rows = [
        {"table_name": "ORDERS", "column_name": "ORDER_ID", "data_type": "VARCHAR", "comment": "Primary order key"},
        {"table_name": "SHIPMENTS", "column_name": "TRACK_CODE", "data_type": "VARCHAR", "comment": "Carrier tracking identifier"},
    ]
    fake_cur = MagicMock()
    fake_cur.fetch_arrow_all.side_effect = RuntimeError("use dict rows")
    fake_cur.description = [("table_name",), ("column_name",), ("data_type",), ("comment",)]
    fake_cur.fetchall.return_value = [tuple(r.values()) for r in rows]
    fake_conn = MagicMock()
    fake_conn.cursor.return_value = fake_cur
    fake_connector = types.SimpleNamespace(connect=MagicMock(return_value=fake_conn))
    fake_sf_pkg = types.ModuleType("snowflake")
    fake_sf_pkg.connector = fake_connector  # type: ignore[attr-defined]
    profile = ConnectionProfile(name="ro", account="org-acct", user="u@example.invalid")
    with (
        patch("snowguard.cve_tls._installed_package_version", return_value="4.8.1"),
        patch("snowguard.cve_tls.verify_package_floor", return_value=None),
        patch("snowguard.client.configure_corporate_tls", return_value=(True, "ok")),
        patch.dict(sys.modules, {"snowflake": fake_sf_pkg, "snowflake.connector": fake_connector}),
        GuardedSnowflakeClient(profile=profile) as client,
    ):
        pack_live = client.schema_pack(search="carrier tracking", max_tables=1)
    assert list(pack_live["tables"]) == ["SHIPMENTS"]
    assert "/* Carrier tracking identifier */" in pack_live["markdown"]
