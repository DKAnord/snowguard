"""Regression tests reproducing and verifying all 7 Astra High-severity security findings."""

from __future__ import annotations

import json
import sys
import threading
import types
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from snowguard.bootstrap import init_workspace
from snowguard.cli import main as cli_main
from snowguard.client import GuardedSnowflakeClient
from snowguard.config import ConnectionProfile, GuardPolicy
from snowguard.cve_tls import (
    is_below_safe_floor,
    is_cve_2026_123859_vulnerable,
    verify_package_floor,
)
from snowguard.errors import SnowguardPolicyError, SnowguardSecurityError
from snowguard.ide_hook import run_hook_cli
from snowguard.mcp_http import create_http_server
from snowguard.mcp_server import INSIGHTS_URI, SnowguardMcpServer
from snowguard.redact import (
    find_pii_tainted_projections,
    is_pii_column,
    redact_rows,
    scrub_text_pii,
)
from snowguard.sql_guard import enforce_sql_policy

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_finding1_cache_isolation_across_role_account_and_twin(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    prof_fin = ConnectionProfile(name="readonly", account="acct-a", user="u@example.invalid", role="FINANCE_RO")
    prof_pub = ConnectionProfile(name="readonly", account="acct-a", user="u@example.invalid", role="PUBLIC")
    prof_other = ConnectionProfile(name="readonly", account="acct-b", user="u@example.invalid", role="FINANCE_RO")

    def _make_fake_connector(val: str) -> tuple[types.ModuleType, types.SimpleNamespace, MagicMock]:
        cur = MagicMock()
        cur.fetch_arrow_all.side_effect = RuntimeError("rows")
        cur.description = [("TAG",)]
        cur.fetchall.return_value = [(val,)]
        conn = MagicMock()
        conn.cursor.return_value = cur
        connector = types.SimpleNamespace(connect=MagicMock(return_value=conn))
        pkg = types.ModuleType("snowflake")
        pkg.connector = connector  # type: ignore[attr-defined]
        return pkg, connector, cur

    pkg_a, conn_a, _ = _make_fake_connector("FIN_SECRET")
    pkg_b, conn_b, _ = _make_fake_connector("PUB_ROW")
    pkg_c, conn_c, _ = _make_fake_connector("ACCT_B_ROW")

    with (
        patch("snowguard.cve_tls._installed_package_version", return_value="4.8.1"),
        patch("snowguard.client.configure_corporate_tls", return_value=(True, "ok")),
        patch("snowguard.cve_tls.verify_package_floor", return_value=None),
    ):
        with (
            patch.dict(sys.modules, {"snowflake": pkg_a, "snowflake.connector": conn_a}),
            GuardedSnowflakeClient(profile=prof_fin, cache_dir=cache_dir, cache_ttl_seconds=60) as c1,
        ):
            assert c1.query("SELECT TAG FROM T").rows[0]["TAG"] == "FIN_SECRET"
        with (
            patch.dict(sys.modules, {"snowflake": pkg_b, "snowflake.connector": conn_b}),
            GuardedSnowflakeClient(profile=prof_pub, cache_dir=cache_dir, cache_ttl_seconds=60) as c2,
        ):
            r2 = c2.query("SELECT TAG FROM T")
            assert r2.rows[0]["TAG"] == "PUB_ROW" and not r2.backend.endswith(":cache")
        with (
            patch.dict(sys.modules, {"snowflake": pkg_c, "snowflake.connector": conn_c}),
            GuardedSnowflakeClient(profile=prof_other, cache_dir=cache_dir, cache_ttl_seconds=60) as c3,
        ):
            r3 = c3.query("SELECT TAG FROM T")
            assert r3.rows[0]["TAG"] == "ACCT_B_ROW" and not r3.backend.endswith(":cache")

    dir_a, dir_b = tmp_path / "twin_a", tmp_path / "twin_b"
    dir_a.mkdir()
    dir_b.mkdir()
    (dir_a / "items.csv").write_text("ID,VAL\n1,FROM_A\n", encoding="utf-8")
    (dir_b / "items.csv").write_text("ID,VAL\n1,FROM_B\n", encoding="utf-8")
    with GuardedSnowflakeClient(twin=dir_a, cache_dir=cache_dir, cache_ttl_seconds=60) as ta:
        assert ta.query("SELECT ID, VAL FROM ITEMS").rows[0]["VAL"] == "FROM_A"
    with GuardedSnowflakeClient(twin=dir_b, cache_dir=cache_dir, cache_ttl_seconds=60) as tb:
        rb = tb.query("SELECT ID, VAL FROM ITEMS")
        assert rb.rows[0]["VAL"] == "FROM_B" and not rb.backend.endswith(":cache")


def test_finding2_pii_redaction_subqueries_union_camelcase_luhn_and_tokens() -> None:
    t_idx, t_alias = find_pii_tainted_projections(
        "WITH c AS (SELECT CONTACT_EMAIL AS em FROM CUSTOMERS) SELECT * FROM c"
    )
    assert "EM" in t_alias and t_idx == set()

    t_sub_i, t_sub_a = find_pii_tainted_projections(
        "SELECT x FROM (SELECT ACCOUNT_IBAN AS x FROM CUSTOMERS) sub"
    )
    assert 0 in t_sub_i and "X" in t_sub_a

    t_u_i, _ = find_pii_tainted_projections(
        "SELECT 'hdr' AS c1 UNION ALL SELECT PHONE_NUMBER FROM CUSTOMERS"
    )
    assert 0 in t_u_i

    for name in (
        "contactEmail",
        "firstName",
        "lastName",
        "ipAddress",
        "salary",
        "nationalId",
        "CUSTOMER_NAME",
        "userName",
    ):
        assert is_pii_column(name), name
    for meta_col in ("TABLE_NAME", "COLUMN_NAME", "SCHEMA_NAME", "DATABASE_NAME"):
        assert not is_pii_column(meta_col), meta_col

    text = (
        "card 4532-0151-1283-0366 url https://alice:s3cr3t@db.example/x "
        "pat ver:1-hint:abc123 phone (415) 555-0199"
    )
    scrubbed = scrub_text_pii(text)
    for leaked in ("4532-0151-1283-0366", "s3cr3t", "ver:1-hint:abc123", "(415) 555-0199"):
        assert leaked not in scrubbed

    rows, _ = redact_rows(["RAW"], [{"RAW": bytearray(b"secret-bytes")}])
    assert rows[0]["RAW"] == "<bytes:12>"


def test_finding3_snapshot_preserves_policy_and_blocks_symlinks_and_secrets(tmp_path: Path) -> None:
    audit = tmp_path / "audit.jsonl"
    strict = GuardPolicy(max_rows=3, max_result_bytes=5_000, block_select_star=True, audit_log_path=audit)
    with GuardedSnowflakeClient(twin=True, policy=strict) as client:
        with pytest.raises(SnowguardPolicyError, match="SELECT \\*"):
            client.snapshot("CUSTOMERS", tmp_path / "snap1", max_rows=5000)
        snap = client.snapshot("SELECT CUSTOMER_ID, REGION FROM CUSTOMERS", tmp_path / "snap2", max_rows=5000)
        assert snap["row_count"] == 3
        assert client.policy is strict
    assert audit.is_file() and audit.read_text(encoding="utf-8").strip()

    with (
        GuardedSnowflakeClient(twin=True, policy=GuardPolicy(redact_pii=False)) as client_nr,
        pytest.raises(SnowguardSecurityError, match="redaction disabled"),
    ):
        client_nr.snapshot("SELECT CUSTOMER_ID FROM CUSTOMERS", tmp_path / "snap3")

    target = tmp_path / "real.csv"
    target.write_text("x", encoding="utf-8")
    link = tmp_path / "link.csv"
    link.symlink_to(target)
    assert cli_main(["query", "SELECT CUSTOMER_ID FROM CUSTOMERS", "--twin", "--format", "csv", "--out", str(link)]) == 2
    assert cli_main(["query", "SELECT CUSTOMER_ID FROM CUSTOMERS", "--twin", "--format", "csv", "--out", str(tmp_path / ".env")]) == 2


def test_finding4_duckdb_external_access_and_sqlite_attach_locked() -> None:
    for sql in (
        "SELECT * FROM read_csv_auto('/etc/hosts')",
        "SELECT getenv('PATH')",
        "ATTACH '/tmp/x.db' AS x",
        "PRAGMA table_info('ORDERS')",
    ):
        with pytest.raises(SnowguardPolicyError):
            enforce_sql_policy(sql, GuardPolicy(read_only=True))

    with GuardedSnowflakeClient(twin=True) as client:
        assert client._twin is not None
        if client._twin.engine == "duckdb":
            with pytest.raises(Exception, match="file system|disabled"):
                client._twin.execute("SELECT * FROM read_csv_auto('/etc/hosts')")
        with pytest.raises(SnowguardSecurityError, match="locked"):
            client._twin.mount_directory(REPO_ROOT)

    with GuardedSnowflakeClient(twin=True, prefer_sqlite_twin=True) as sq_client:
        assert sq_client._twin is not None
        with pytest.raises(Exception, match="not authorized"):
            sq_client._twin.execute("ATTACH DATABASE ':memory:' AS extra")


def test_finding5_least_privilege_skill_init_and_hook_chaining(tmp_path: Path) -> None:
    skill = (REPO_ROOT / "skills" / "snowflake-safe-query" / "SKILL.md").read_text(encoding="utf-8")
    allowed_line = next(line for line in skill.splitlines() if line.startswith("allowed-tools:"))
    assert "Bash" not in allowed_line and "Read" not in allowed_line and "Grep" not in allowed_line
    assert "mcp__snowguard-ro__snowflake_read_query" in allowed_line

    ws = tmp_path / "proj"
    ws.mkdir()
    init_workspace(ws, target="claude", profile="ro")
    settings = json.loads((ws / ".claude/settings.json").read_text(encoding="utf-8"))
    assert "enabledMcpjsonServers" not in settings
    assert not any(rule.endswith("snowguard *)" ) for rule in settings["permissions"]["allow"])
    assert "Bash(*--out *)" in settings["permissions"]["deny"]
    assert "Bash(*snowguard snapshot*)" in settings["permissions"]["deny"]

    for cmd in (
        'snowguard query "SELECT 1" && whoami',
        "snowguard snapshot CUSTOMERS --out .snowguard/twin",
        'snowguard query "SELECT 1" --out dump.csv',
    ):
        _, out_vs, _ = run_hook_cli(json.dumps({"toolName": "bash", "toolArgs": {"command": cmd}}))
        assert json.loads(out_vs)["permissionDecision"] == "deny"


def test_finding6_http_mcp_loopback_token_and_session_isolation() -> None:
    def _post(url: str, body: dict, headers: dict[str, str]) -> tuple[int, dict[str, str], str]:
        req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), method="POST", headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, dict(resp.headers.items()), resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers.items()), exc.read().decode("utf-8")

    with GuardedSnowflakeClient(twin=True) as client:
        server = SnowguardMcpServer(client)
        with pytest.raises(SnowguardSecurityError, match="loopback"):
            create_http_server(server, host="0.0.0.0", port=0, auth_token="x" * 24)
        with pytest.raises(SnowguardSecurityError, match="16"):
            create_http_server(server, host="127.0.0.1", port=0, auth_token="short")

        tok = "s" * 24
        httpd = create_http_server(server, host="127.0.0.1", port=0, auth_token=tok)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{port}/mcp"
            hdr = {"Authorization": f"Bearer {tok}", "Content-Type": "application/json"}
            c1, h1, _ = _post(url, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}, hdr)
            c2, h2, _ = _post(url, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}, hdr)
            sid1, sid2 = h1["Mcp-Session-Id"], h2["Mcp-Session-Id"]
            assert c1 == 200 and c2 == 200 and sid1 != sid2

            _post(
                url,
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "snowflake_append_insight", "arguments": {"insight": "SESSION_1_SECRET"}}},
                {**hdr, "Mcp-Session-Id": sid1},
            )
            _, _, body2 = _post(
                url,
                {"jsonrpc": "2.0", "id": 3, "method": "resources/read", "params": {"uri": INSIGHTS_URI}},
                {**hdr, "Mcp-Session-Id": sid2},
            )
            assert "SESSION_1_SECRET" not in body2

            del_req = urllib.request.Request(url, method="DELETE", headers={**hdr, "Mcp-Session-Id": sid1})
            with urllib.request.urlopen(del_req, timeout=5) as resp:
                assert resp.status == 200
            c_gone, _, _ = _post(
                url,
                {"jsonrpc": "2.0", "id": 4, "method": "resources/read", "params": {"uri": INSIGHTS_URI}},
                {**hdr, "Mcp-Session-Id": sid1},
            )
            assert c_gone == 404
        finally:
            httpd.shutdown()
            httpd.server_close()
            thread.join(timeout=2)


def test_finding7_dependency_and_prerelease_floors() -> None:
    for bad in ("3.18.1", "4.7.1", "4.8.0", "4.8.1rc1", "4.8.1.dev0", "5.0.0", "5.1.9", "5.2.0a1"):
        assert is_below_safe_floor(bad), bad
        assert is_cve_2026_123859_vulnerable(bad), bad
    for ok in ("4.8.1", "4.9.0", "5.2.0"):
        assert not is_below_safe_floor(ok), ok
    for pkg, ver in (
        ("duckdb", "1.4.1"),
        ("pyarrow", "26.0.0"),
        ("urllib3", "2.7.0"),
        ("cryptography", "48.0.0"),
        ("requests", "2.33.0"),
    ):
        with pytest.raises(SnowguardSecurityError, match=pkg):
            verify_package_floor(pkg, version=ver)
