"""Tests for stdio MCP server, CLI subcommands, IDE preToolUse hook, and check_limits.py."""

from __future__ import annotations

import io
import json
import subprocess
import sys
from pathlib import Path

import pytest

from snowguard.cli import main as cli_main
from snowguard.client import GuardedSnowflakeClient
from snowguard.ide_hook import run_hook_cli
from snowguard.mcp_server import INSIGHTS_URI, SnowguardMcpServer

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_mcp_server_full_jsonrpc_roundtrip() -> None:
    with GuardedSnowflakeClient(twin=True) as client:
        server = SnowguardMcpServer(client)
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "snowflake_list_objects", "arguments": {"kind": "tables"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "snowflake_describe_table", "arguments": {"table_name": "CUSTOMERS"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "snowflake_check_sql",
                    "arguments": {"sql": "SELECT * FROM ORDERS WHERE YEAR(ORDER_DATE) = 2026"},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "snowflake_read_query",
                    "arguments": {"sql": "SELECT CUSTOMER_ID, CONTACT_EMAIL FROM CUSTOMERS"},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "snowflake_read_query", "arguments": {"sql": "DROP TABLE ORDERS"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {"name": "snowflake_append_insight", "arguments": {"insight": "EU has 5 orders."}},
            },
            {"jsonrpc": "2.0", "id": 9, "method": "resources/read", "params": {"uri": INSIGHTS_URI}},
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "snowflake_schema_pack", "arguments": {"max_tables": 10}},
            },
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "snowflake_explain_query",
                    "arguments": {"sql": "SELECT ORDER_ID FROM ORDERS WHERE YEAR(ORDER_DATE) = 2026"},
                },
            },
        ]
        stdin_buf = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
        stdout_buf = io.StringIO()
        assert server.serve_stdio(inp=stdin_buf, out=stdout_buf) == 0

    responses = [json.loads(line) for line in stdout_buf.getvalue().splitlines() if line.strip()]
    assert len(responses) == 11
    assert responses[0]["result"]["serverInfo"]["name"] == "snowguard"
    assert len(responses[1]["result"]["tools"]) == 8
    assert all(t["annotations"]["readOnlyHint"] is True for t in responses[1]["result"]["tools"])

    listed = json.loads(responses[2]["result"]["content"][0]["text"])["objects"]
    assert "CUSTOMERS" in listed

    described = json.loads(responses[3]["result"]["content"][0]["text"])["columns"]
    assert any(c["name"] == "CONTACT_EMAIL" and c["pii_redacted"] is True for c in described)

    assert json.loads(responses[4]["result"]["content"][0]["text"])["count"] >= 2
    assert json.loads(responses[5]["result"]["content"][0]["text"])["rows"][0]["CONTACT_EMAIL"] == "[REDACTED_PII]"
    assert responses[6]["result"]["isError"] is True
    assert "DROP" in responses[6]["result"]["content"][0]["text"]
    assert responses[7]["result"]["isError"] is False
    assert "EU has 5 orders." in responses[8]["result"]["contents"][0]["text"]

    pack_md = responses[9]["result"]["content"][0]["text"]
    assert "# Schema Pack" in pack_md and "[PII]" in pack_md and "[STAGING: use QUALIFY dedup]" in pack_md

    exp = json.loads(responses[10]["result"]["content"][0]["text"])
    assert exp["cost_safe"] is False and any("SG001" in w for w in exp["warnings"])


@pytest.mark.parametrize(
    ("event", "should_deny"),
    [
        ({"toolName": "edit", "toolArgs": {"path": "connections.toml"}}, True),
        ({"toolName": "edit", "toolArgs": {"path": "keys/rsa_key.p8"}}, True),
        ({"toolName": "edit", "toolArgs": {"path": ".env.local"}}, True),
        ({"toolName": "Read", "toolArgs": {"file_path": "connections.toml"}}, True),
        ({"toolName": "read_file", "toolArgs": {"path": ".env"}}, True),
        ({"toolName": "read_file", "toolArgs": {"path": "keys/rsa_key.p8"}}, True),
        ({"toolName": "read_file", "toolArgs": {"path": "examples/connections.toml.example"}}, False),
        ({"toolName": "edit", "toolArgs": {"path": "examples/connections.toml.example"}}, False),
        ({"toolName": "bash", "toolArgs": {"command": "cat .env"}}, True),
        ({"toolName": "powershell", "toolArgs": {"command": "Get-Content connections.toml"}}, True),
        ({"toolName": "bash", "toolArgs": {"command": "snow sql --password abc"}}, True),
        ({"toolName": "bash", "toolArgs": {"command": "snowguard query --no-redact SELECT 1"}}, True),
        ({"toolName": "bash", "toolArgs": {"command": "python app.py insecure_mode=True"}}, True),
        ({"toolName": "bash", "toolArgs": {"command": "git add -f connections.toml"}}, True),
        ({"toolName": "powershell", "toolArgs": {"command": "DROP TABLE PROD.ORDERS"}}, True),
        ({"toolName": "powershell", "toolArgs": {"command": "pytest -q"}}, False),
    ],
)
def test_ide_hook_vscode_and_claude_modes(event: dict, should_deny: bool) -> None:
    code_vs, out_vs, err_vs = run_hook_cli(json.dumps(event), fmt="vscode")
    assert code_vs == 0 and err_vs == ""
    if should_deny:
        assert json.loads(out_vs)["permissionDecision"] == "deny"
        code_cl, out_cl, err_cl = run_hook_cli(json.dumps(event), fmt="claude")
        assert code_cl == 2 and out_cl == "" and "Snowguard policy" in err_cl
    else:
        assert out_vs == ""


def test_cli_password_rejected_doctor_and_demo(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli_main(["query", "--password", "secret", "SELECT 1"]) == 2
    assert "Refusing --password" in capsys.readouterr().err

    assert cli_main(["doctor", "--scan-root", str(REPO_ROOT / "nonexistent"), "--json"]) == 0
    assert "cve_2026_15925_safe" in json.loads(capsys.readouterr().out)

    assert cli_main(["demo"]) == 0
    assert "Static SQL findings" in capsys.readouterr().out


def test_check_limits_script_passes() -> None:
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "check_limits.py")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert "OK:" in proc.stdout
