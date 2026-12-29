"""Tests for v0.2.x features: Claude Code plugin, init, schema-pack, explain, snapshot & cache."""

from __future__ import annotations

import json
import sys
import types
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from snowguard.bootstrap import init_workspace
from snowguard.cli import main as cli_main
from snowguard.client import GuardedSnowflakeClient
from snowguard.config import ConnectionProfile
from snowguard.errors import SnowguardError, SnowguardPolicyError

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_claude_plugin_manifest_and_skill_contract() -> None:
    manifest = json.loads((REPO_ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    assert manifest["name"] == "snowguard"
    assert manifest["version"] == "0.7.1"

    skill_text = (REPO_ROOT / "skills" / "snowflake-safe-query" / "SKILL.md").read_text(encoding="utf-8")
    assert "name: snowflake-safe-query" in skill_text
    assert "allowed-tools: mcp__snowguard-ro__" in skill_text
    assert "Do not pause to ask the user to configure an external Snowflake MCP connector" in skill_text
    assert "snowguard schema-pack" in skill_text
    assert "snowflake_preflight" in skill_text
    assert "--no-redact" in skill_text


def test_init_workspace_runner_detection_merge_and_idempotency(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ws = tmp_path / "team_repo"
    ws.mkdir()

    dry = init_workspace(ws, target="all", profile="readonly", dry_run=True)
    assert dry and all(item["action"] == "created" for item in dry)
    assert list(ws.iterdir()) == []

    first = init_workspace(ws, target="all", profile="readonly")
    assert {item["path"] for item in first} == {
        "CLAUDE.md",
        ".claude/skills/snowflake-safe-query/SKILL.md",
        ".claude/settings.json",
        ".mcp.json",
        ".vscode/mcp.json",
        ".github/hooks/snowguard-hooks.json",
        ".github/copilot-instructions.md",
        ".gitignore",
    }
    # Single MCP server by default (no duplicate twin toolset)
    default_mcp = json.loads((ws / ".mcp.json").read_text(encoding="utf-8"))
    assert list(default_mcp["mcpServers"]) == ["snowguard-ro"]

    # Adding uv.lock triggers automatic `uv run snowguard` runner detection
    (ws / "uv.lock").write_text("", encoding="utf-8")
    (ws / "CLAUDE.md").write_text("# Team Notes\nKeep custom rule intact.\n", encoding="utf-8")
    (ws / ".claude/settings.json").write_text(
        json.dumps({"enabledMcpjsonServers": ["jira"], "permissions": {"allow": ["Bash(pytest *)"]}}),
        encoding="utf-8",
    )
    (ws / ".mcp.json").write_text(json.dumps({"mcpServers": {"other": {"command": "echo"}}}), encoding="utf-8")

    init_workspace(ws, target="all", profile="team_ro", include_twin_mcp=True)
    assert "Keep custom rule intact." in (ws / "CLAUDE.md").read_text(encoding="utf-8")

    merged_settings = json.loads((ws / ".claude/settings.json").read_text(encoding="utf-8"))
    # Default init does NOT auto-trust MCP servers or add Bash allow rules unless opted in.
    assert merged_settings["enabledMcpjsonServers"] == ["jira"]
    assert merged_settings["permissions"]["allow"] == ["Bash(pytest *)"]
    assert "Bash(*--no-redact*)" in merged_settings["permissions"]["deny"]
    assert "Read" in merged_settings["hooks"]["PreToolUse"][0]["matcher"]
    assert "Grep" in merged_settings["hooks"]["PreToolUse"][0]["matcher"]
    assert merged_settings["hooks"]["PreToolUse"][0]["hooks"][0]["command"] == "uv run snowguard hook --format claude"

    init_workspace(
        ws,
        target="all",
        profile="team_ro",
        include_twin_mcp=True,
        trust_mcp=True,
        allow_shell=True,
    )
    trusted_settings = json.loads((ws / ".claude/settings.json").read_text(encoding="utf-8"))
    assert {"jira", "snowguard-ro", "snowguard-twin"}.issubset(trusted_settings["enabledMcpjsonServers"])
    assert "Bash(uv run snowguard query --profile team_ro *)" in trusted_settings["permissions"]["allow"]
    assert "Bash(uv run snowguard query *)" not in trusted_settings["permissions"]["allow"]

    merged_mcp = json.loads((ws / ".mcp.json").read_text(encoding="utf-8"))
    assert "other" in merged_mcp["mcpServers"]
    assert merged_mcp["mcpServers"]["snowguard-ro"]["command"] == "uv"
    assert merged_mcp["mcpServers"]["snowguard-ro"]["args"][:4] == ["run", "snowguard", "mcp", "--profile"]
    assert "snowguard-twin" in merged_mcp["mcpServers"]

    third = init_workspace(
        ws,
        target="all",
        profile="team_ro",
        include_twin_mcp=True,
        trust_mcp=True,
        allow_shell=True,
    )
    assert all(item["action"] == "unchanged" for item in third)

    assert cli_main(["init", "--dir", str(ws), "--target", "claude", "--profile", "team_ro", "--with-twin", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["target"] == "claude"

    with pytest.raises(SnowguardError):
        init_workspace(ws, target="invalid")


def test_schema_pack_tags_pii_and_staging(capsys: pytest.CaptureFixture[str]) -> None:
    with GuardedSnowflakeClient(twin=True) as client:
        pack = client.schema_pack(max_tables=10)
    assert pack["table_count"] == 3
    assert pack["pii_columns_total"] >= 3
    assert "CONTACT_EMAIL:" in pack["markdown"] and "[PII]" in pack["markdown"]
    assert "PHONE_NUMBER:" in pack["markdown"]
    assert "STG_ORDER_EVENTS [STAGING: use QUALIFY dedup]" in pack["markdown"]

    assert cli_main(["schema-pack", "--twin", "--tables", "CUSTOMERS", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["table_count"] == 1


def test_explain_local_and_mocked_snowflake_json_cost_gate(capsys: pytest.CaptureFixture[str]) -> None:
    with GuardedSnowflakeClient(twin=True) as client:
        bad = client.explain("SELECT ORDER_ID FROM ORDERS WHERE YEAR(ORDER_DATE) = 2026")
        assert bad["cost_safe"] is False and any("SG001" in w for w in bad["warnings"])

        good = client.explain("SELECT ORDER_ID FROM ORDERS WHERE ORDER_DATE >= '2026-01-01'")
        assert good["cost_safe"] is True and good["plan_preview"]

        with pytest.raises(SnowguardPolicyError):
            client.explain("DELETE FROM ORDERS WHERE ORDER_ID = 'X'")

    assert cli_main(["explain", "--twin", "--strict", "SELECT ORDER_ID FROM ORDERS WHERE YEAR(ORDER_DATE) = 2026"]) == 1
    assert cli_main(["explain", "--twin", "--strict", "SELECT ORDER_ID FROM ORDERS WHERE ORDER_DATE >= '2026-01-01'"]) == 0
    capsys.readouterr()

    profile = ConnectionProfile(name="readonly", account="org-acct", user="u@example.invalid")
    expensive_plan = json.dumps({"GlobalStats": {"partitionsTotal": 500, "partitionsAssigned": 490, "bytesAssigned": 25_000_000_000}})
    cheap_plan = json.dumps({"GlobalStats": {"partitionsTotal": 500, "partitionsAssigned": 5, "bytesAssigned": 10_000_000}})

    fake_cur = MagicMock()
    fake_cur.fetch_arrow_all.side_effect = RuntimeError("use dict rows")
    fake_cur.description = [("EXPLAIN_JSON",)]
    fake_cur.fetchall.side_effect = [[(expensive_plan,)], [(cheap_plan,)]]
    fake_conn = MagicMock()
    fake_conn.cursor.return_value = fake_cur
    fake_connector = types.SimpleNamespace(connect=MagicMock(return_value=fake_conn))
    fake_sf_pkg = types.ModuleType("snowflake")
    fake_sf_pkg.connector = fake_connector  # type: ignore[attr-defined]

    with (
        patch("snowguard.cve_tls._installed_package_version", return_value="4.8.1"),
        patch("snowguard.cve_tls.verify_package_floor", return_value=None),
        patch("snowguard.client.configure_corporate_tls", return_value=(True, "ok")),
        patch.dict(sys.modules, {"snowflake": fake_sf_pkg, "snowflake.connector": fake_connector}),
        GuardedSnowflakeClient(profile=profile) as client,
    ):
        res_exp = client.explain("SELECT ORDER_ID FROM ORDERS")
        assert res_exp["cost_safe"] is False and res_exp["partition_ratio"] == 0.98 and len(res_exp["warnings"]) == 2
        res_cheap = client.explain("SELECT ORDER_ID FROM ORDERS WHERE ORDER_DATE >= '2026-01-01'")
        assert res_cheap["cost_safe"] is True and res_cheap["partition_ratio"] == 0.01


def test_snapshot_redacts_before_disk_and_query_ttl_cache_hits(tmp_path: Path) -> None:
    snap_dir = tmp_path / "snap"
    with GuardedSnowflakeClient(twin=True) as client:
        pq_snap = client.snapshot("CUSTOMERS", snap_dir, fmt="parquet")
        csv_snap = client.snapshot("CUSTOMERS", snap_dir, name="customers_csv", fmt="csv")

    assert pq_snap["format"] == "parquet" and Path(pq_snap["path"]).is_file()
    assert "CONTACT_EMAIL" in pq_snap["redacted_columns"]
    csv_text = Path(csv_snap["path"]).read_text(encoding="utf-8")
    assert "alice@example.invalid" not in csv_text and "[REDACTED_PII]" in csv_text
    assert {"customers", "customers_csv"}.issubset(json.loads((snap_dir / "manifest.json").read_text(encoding="utf-8"))["datasets"])

    with GuardedSnowflakeClient(twin=snap_dir) as offline_client:
        res = offline_client.query("SELECT CUSTOMER_ID, CONTACT_EMAIL FROM CUSTOMERS")
        assert res.row_count == 4 and res.rows[0]["CONTACT_EMAIL"] == "[REDACTED_PII]"

    cache_dir = tmp_path / "cache"
    with GuardedSnowflakeClient(twin=True, cache_dir=cache_dir, cache_ttl_seconds=60) as cached_client:
        assert cached_client._twin is not None
        with patch.object(cached_client._twin, "execute", wraps=cached_client._twin.execute) as spy_exec:
            r1 = cached_client.query("SELECT ORDER_ID FROM ORDERS ORDER BY ORDER_ID")
            r2 = cached_client.query("SELECT ORDER_ID FROM ORDERS ORDER BY ORDER_ID")
            assert spy_exec.call_count == 1 and r1.row_count == r2.row_count == 12 and r2.backend.endswith(":cache")
