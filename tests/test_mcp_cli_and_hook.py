"""Tests for stdio MCP server, CLI subcommands, IDE preToolUse hook, and check_limits.py."""

from __future__ import annotations

import io
import json
import struct
import subprocess
import sys
import threading
import types
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from snowguard.cli import main as cli_main
from snowguard.client import GuardedSnowflakeClient
from snowguard.errors import SnowguardSecurityError
from snowguard.ide_hook import run_hook_cli
from snowguard.mcp_http import create_http_server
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
    assert len(responses[1]["result"]["tools"]) == 9
    tools_by_name = {t["name"]: t for t in responses[1]["result"]["tools"]}
    assert "snowflake_preflight" in tools_by_name
    assert tools_by_name["snowflake_append_insight"]["annotations"]["readOnlyHint"] is False
    assert all(
        t["annotations"]["readOnlyHint"] is True
        for name, t in tools_by_name.items()
        if name != "snowflake_append_insight"
    )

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


def test_mcp_stdio_sso_stdout_redirect_lazy_profile_and_protocol_negotiation(tmp_path: Path) -> None:
    conn_file = tmp_path / "connections.toml"
    with GuardedSnowflakeClient(profile="readonly", connections_file=conn_file, lazy_profile=True) as client:
        server = SnowguardMcpServer(client)
        r_init = server.handle_request(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}
        )
        assert r_init is not None and r_init["result"]["protocolVersion"] == "2025-03-26"
        r_init2 = server.handle_request(
            {"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}
        )
        assert r_init2 is not None and r_init2["result"]["protocolVersion"] == "2025-06-18"
        r_init3 = server.handle_request(
            {"jsonrpc": "2.0", "id": 3, "method": "initialize", "params": {"protocolVersion": "2099-01-01"}}
        )
        assert r_init3 is not None and r_init3["result"]["protocolVersion"] == "2025-06-18"
        r_prompts = server.handle_request({"jsonrpc": "2.0", "id": 4, "method": "prompts/list"})
        assert r_prompts is not None and r_prompts["result"]["prompts"] == []

        r_doc = server.handle_request(
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "snowflake_doctor", "arguments": {}}}
        )
        doc_payload = json.loads(r_doc["result"]["content"][0]["text"])  # type: ignore[index]
        assert doc_payload["profile_ready"] is False
        assert doc_payload["connections_file_exists"] is False

        r_chk = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "snowflake_check_sql", "arguments": {"sql": "SELECT ORDER_ID FROM ORDERS"}},
            }
        )
        assert r_chk is not None and r_chk["result"]["isError"] is False

        r_err = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "snowflake_read_query", "arguments": {"sql": "SELECT 1"}},
            }
        )
        assert r_err is not None and r_err["result"]["isError"] is True

        # Create connections.toml mid-session and ensure SSO stdout prints go to stderr, not JSON-RPC stdout.
        conn_file.write_text(
            '[readonly]\naccount = "org-acct"\nuser = "analyst@example.invalid"\nauthenticator = "externalbrowser"\n',
            encoding="utf-8",
        )
        fake_cur = MagicMock()
        fake_cur.fetch_arrow_all.side_effect = RuntimeError("use rows")
        fake_cur.description = [("OK",)]
        fake_cur.fetchall.return_value = [(1,)]
        fake_conn = MagicMock()
        fake_conn.cursor.return_value = fake_cur

        def _fake_connect(**_: object) -> MagicMock:
            print("Initiating login request with your identity provider...")
            return fake_conn

        fake_connector = types.SimpleNamespace(connect=_fake_connect)
        fake_sf_pkg = types.ModuleType("snowflake")
        fake_sf_pkg.connector = fake_connector  # type: ignore[attr-defined]

        inp = io.StringIO(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 8,
                    "method": "tools/call",
                    "params": {"name": "snowflake_read_query", "arguments": {"sql": "SELECT 1 AS OK"}},
                }
            )
            + "\n"
        )
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with (
            patch("snowguard.cve_tls._installed_package_version", return_value="4.8.1"),
            patch("snowguard.cve_tls.verify_package_floor", return_value=None),
            patch("snowguard.client.configure_corporate_tls", return_value=(True, "ok")),
            patch.dict(sys.modules, {"snowflake": fake_sf_pkg, "snowflake.connector": fake_connector}),
        ):
            assert server.serve_stdio(inp=inp, out=out_buf, err=err_buf) == 0

    lines = [json.loads(line) for line in out_buf.getvalue().splitlines() if line.strip()]
    assert len(lines) == 1 and lines[0]["id"] == 8 and lines[0]["result"]["isError"] is False
    assert "Initiating login request" in err_buf.getvalue()


def test_mcp_streamable_http_transport_and_security_guards() -> None:
    def _req(url: str, *, method: str = "GET", data: bytes | None = None, headers: dict[str, str] | None = None) -> tuple[int, str]:
        req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode("utf-8")

    with GuardedSnowflakeClient(twin=True) as client:
        server = SnowguardMcpServer(client)
        with pytest.raises(SnowguardSecurityError, match="loopback"):
            create_http_server(server, host="0.0.0.0", port=0, auth_token="tok-1234567890abcdef")

        httpd = create_http_server(server, host="127.0.0.1", port=0, auth_token="tok-1234567890abcdef")
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{port}"
            auth = {"Authorization": "Bearer tok-1234567890abcdef", "Content-Type": "application/json"}
            code, body = _req(f"{base}/health", headers=auth)
            assert code == 200 and json.loads(body)["status"] == "ok"

            code, _ = _req(f"{base}/mcp", method="POST", data=b"{}", headers={"Content-Type": "application/json"})
            assert code == 401

            code, _ = _req(
                f"{base}/mcp",
                method="POST",
                data=b"{}",
                headers={**auth, "Origin": "https://evil.example"},
            )
            assert code == 403

            code, _ = _req(
                f"{base}/mcp",
                method="POST",
                data=b"{}",
                headers={**auth, "Host": "evil.example"},
            )
            assert code == 403

            code, _ = _req(f"{base}/mcp", method="GET", headers=auth)
            assert code == 405

            notif = json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode("utf-8")
            code, _ = _req(f"{base}/mcp", method="POST", data=notif, headers=auth)
            assert code == 202

            call = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "snowflake_read_query",
                        "arguments": {"sql": "SELECT CUSTOMER_ID, CONTACT_EMAIL FROM CUSTOMERS"},
                    },
                }
            ).encode("utf-8")
            code, body = _req(f"{base}/mcp", method="POST", data=call, headers=auth)
            assert code == 200
            payload = json.loads(json.loads(body)["result"]["content"][0]["text"])
            assert payload["rows"][0]["CONTACT_EMAIL"] == "[REDACTED_PII]"
        finally:
            httpd.shutdown()
            httpd.server_close()
            thread.join(timeout=2)


def test_brand_logo_assets_valid() -> None:
    assets_dir = REPO_ROOT / "assets"
    for svg_name in ("icon.svg", "logo.svg", "logo-dark.svg"):
        root = ET.fromstring((assets_dir / svg_name).read_text(encoding="utf-8"))
        assert root.tag.endswith("svg")
    png_bytes = (assets_dir / "icon.png").read_bytes()
    assert png_bytes[:8] == b"\x89PNG\r\n\x1a\n"
    assert struct.unpack(">II", png_bytes[16:24]) == (256, 256)


def test_mcp_server_docstring_matches_tool_defs_count() -> None:
    from snowguard.mcp_server import TOOL_DEFS

    doc = SnowguardMcpServer.__doc__ or ""
    assert f"exposing {len(TOOL_DEFS)} read-only" in doc


def test_ide_hook_blocks_extended_ddl_without_false_positives() -> None:
    from snowguard.ide_hook import evaluate_tool_event

    blocked = (
        "TRUNCATE ORDERS", "TRUNCATE IF EXISTS FACT_DEMAND", "DROP VIEW V_SALES",
        "DROP MATERIALIZED VIEW MV_1", "DROP DYNAMIC TABLE DT_1", "DROP STAGE RAW_STG",
        "DROP STREAM S_1", "DROP TASK T_1", "ALTER ACCOUNT SET USE_CACHED_RESULT=FALSE",
    )
    for cmd in blocked:
        allowed, _ = evaluate_tool_event({"toolName": "bash", "toolArgs": {"command": f"snowsql -q '{cmd}'"}})
        assert not allowed, f"expected blocked: {cmd}"
    benign = (
        'snowguard preflight "SELECT STAGE_NAME, TASK_CODE, VIEW_LABEL FROM ORDERS" --twin --json',
        "echo view stage task stream account ok",
    )
    for cmd in benign:
        allowed, _ = evaluate_tool_event({"toolName": "bash", "toolArgs": {"command": cmd}})
        assert allowed, f"unexpected false rejection: {cmd}"
