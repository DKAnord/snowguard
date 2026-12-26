"""Tests for v0.4.0 security hardening, managed-IT config/TLS ergonomics, and IPv6 HTTP MCP."""

from __future__ import annotations

import json
import socket
from pathlib import Path

import pytest

from snowguard.cli import main as cli_main
from snowguard.client import GuardedSnowflakeClient
from snowguard.config import GuardPolicy, list_profile_summaries, resolve_default_profile_name
from snowguard.cve_tls import ensure_sso_loopback_no_proxy, inspect_managed_it_tls
from snowguard.errors import SnowguardPolicyError
from snowguard.ide_hook import run_hook_cli
from snowguard.mcp_http import create_http_server
from snowguard.mcp_server import SnowguardMcpServer
from snowguard.redact import REDACTED_MARKER, redact_rows
from snowguard.sql_guard import enforce_sql_policy


@pytest.mark.parametrize(
    "bad_sql",
    [
        "SELECT 'a\\'' ; DROP TABLE ORDERS; --'",
        "SELECT 'a\\' ; DROP TABLE ORDERS; --'",
        "SELECT 'unterminated",
        "SELECT /* unterminated comment",
        "SELECT /* outer /* nested */ still */ 1",
        "SELECT $$unterminated",
        "SELECT SYSTEM$SEND_EMAIL('alert', 'a@example.invalid', 's', 'b')",
        "SELECT SYSTEM$CANCEL_ALL_QUERIES()",
        "LIST @~",
        "SELECT * FROM @my_stage",
        "SHOW USERS",
        "SHOW TERSE GRANTS",
        "SHOW SECRETS",
    ],
)
def test_dual_lexer_strict_comments_and_read_mode_guards(bad_sql: str) -> None:
    with pytest.raises(SnowguardPolicyError):
        enforce_sql_policy(bad_sql, GuardPolicy(read_only=True))


def test_bom_sql_and_safe_show_allowed() -> None:
    cleaned = enforce_sql_policy("\ufeffSELECT ORDER_ID FROM ORDERS", GuardPolicy(max_rows=10))
    assert cleaned == "SELECT ORDER_ID FROM ORDERS LIMIT 10"
    assert enforce_sql_policy("SHOW TABLES", GuardPolicy(read_only=True)) == "SHOW TABLES"


def test_transitive_cte_nested_variant_token_scrub_and_no_redact_cache_bypass(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    with GuardedSnowflakeClient(twin=True, cache_dir=cache_dir, cache_ttl_seconds=60) as client:
        res = client.query(
            "WITH c1 AS (SELECT CONTACT_EMAIL AS x FROM CUSTOMERS), "
            "c2 AS (SELECT x AS y FROM c1) "
            "SELECT y FROM c2"
        )
        assert res.rows[0]["y"] == REDACTED_MARKER
        assert list(cache_dir.glob("*.json"))

    cache_nr = tmp_path / "cache_no_redact"
    with GuardedSnowflakeClient(
        twin=True,
        policy=GuardPolicy(redact_pii=False),
        cache_dir=cache_nr,
        cache_ttl_seconds=60,
    ) as client_nr:
        client_nr.query("SELECT CUSTOMER_ID FROM CUSTOMERS")
    assert not cache_nr.exists() or not list(cache_nr.glob("*.json"))

    fake_jwt = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
        "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    )
    rows, _ = redact_rows(
        ["PAYLOAD", "NOTE"],
        [
            {
                "PAYLOAD": {"user": {"email": "a@b.invalid", "id": 1}, "meta": [{"phone": "123"}]},
                "NOTE": (
                    f"{fake_jwt} Bearer secret_token_value_12345 "
                    'AKIAIOSFODNN7EXAMPLE {"token": "xyz987", "ok": 1}'
                ),
            }
        ],
    )
    payload = rows[0]["PAYLOAD"]
    assert payload["user"]["email"] == REDACTED_MARKER
    assert payload["user"]["id"] == 1
    assert payload["meta"][0]["phone"] == REDACTED_MARKER
    note = rows[0]["NOTE"]
    assert fake_jwt not in note
    assert "secret_token_value_12345" not in note
    assert "AKIAIOSFODNN7EXAMPLE" not in note
    assert "xyz987" not in note


def test_ide_hook_closes_grep_config_toml_and_shell_bypasses() -> None:
    for ev in (
        {"toolName": "Grep", "toolArgs": {"pattern": ".", "path": "connections.toml"}},
        {"toolName": "bash", "toolArgs": {"command": "rg . .env"}},
        {"toolName": "bash", "toolArgs": {"command": "python -c \"open('connections.toml')\""}},
        {"toolName": "Read", "toolArgs": {"file_path": ".snowflake/config.toml"}},
    ):
        _, out_vs, _ = run_hook_cli(json.dumps(ev), fmt="vscode")
        assert json.loads(out_vs)["permissionDecision"] == "deny"

    _, out_ok, _ = run_hook_cli(
        json.dumps({"toolName": "Read", "toolArgs": {"file_path": ".snowflake/config.toml.example"}}),
        fmt="vscode",
    )
    assert out_ok == ""


def test_config_toml_fallback_profiles_bom_excel_and_proxy_sanitization(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    sf_home = tmp_path / ".snowflake"
    sf_home.mkdir()
    cfg = sf_home / "config.toml"
    cfg.write_text(
        'default_connection_name = "corp_ro"\n'
        '[connections.corp_ro]\n'
        'account = "org-acct"\n'
        'user = "analyst@example.invalid"\n'
        'role = "ANALYST_RO"\n'
        'warehouse = "COMPUTE_WH"\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("SNOWFLAKE_HOME", str(sf_home))
    monkeypatch.delenv("SNOWFLAKE_CONNECTIONS_FILE", raising=False)
    monkeypatch.delenv("SNOWFLAKE_DEFAULT_CONNECTION_NAME", raising=False)
    monkeypatch.delenv("SNOWFLAKE_CONNECTION_NAME", raising=False)

    assert resolve_default_profile_name() == "corp_ro"
    with GuardedSnowflakeClient() as client:
        assert client.backend_name == "snowflake:corp_ro"

    summary = list_profile_summaries()
    assert summary["default_profile"] == "corp_ro"
    assert summary["profiles"][0]["name"] == "corp_ro"
    assert summary["profiles"][0]["is_default"] is True

    assert cli_main(["profiles", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["profiles"][0]["account"] == "org-acct"

    monkeypatch.setenv("HTTPS_PROXY", "http://corpuser:SuperSecretPass@proxy.corp.example:8443")
    monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "missing_ca.pem"))
    monkeypatch.setenv("no_proxy", "corp.internal")
    no_proxy = ensure_sso_loopback_no_proxy()
    assert "::1" in no_proxy and "localhost" in no_proxy and "127.0.0.1" in no_proxy
    info = inspect_managed_it_tls()
    assert "SuperSecretPass" not in info["proxy_url"]
    assert info["proxy_url"] == "http://proxy.corp.example:8443"
    assert info["ca_bundle_warnings"]

    sql_file = tmp_path / "customers.sql"
    sql_file.write_bytes(b"\xef\xbb\xbfSELECT CUSTOMER_ID, CONTACT_EMAIL FROM CUSTOMERS")
    out_csv = tmp_path / "out.csv"
    assert (
        cli_main([
            "query", str(sql_file), "--twin", "--format", "csv", "--excel-bom", "--out", str(out_csv)
        ])
        == 0
    )
    raw = out_csv.read_bytes()
    assert raw.startswith(b"\xef\xbb\xbf")
    assert REDACTED_MARKER in raw.decode("utf-8-sig")


def test_http_mcp_ipv6_loopback_bind() -> None:
    if not socket.has_ipv6:
        pytest.skip("IPv6 unavailable")
    try:
        probe = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        probe.bind(("::1", 0))
        probe.close()
    except OSError:
        pytest.skip("IPv6 loopback disabled in container")
    with GuardedSnowflakeClient(twin=True) as client:
        httpd = create_http_server(
            SnowguardMcpServer(client), host="::1", port=0, auth_token="tok-1234567890abcdef"
        )
        try:
            assert httpd.address_family == socket.AF_INET6
        finally:
            httpd.server_close()
