"""Idempotent workspace setup (`snowguard init`) for Claude Code and VS Code."""

from __future__ import annotations

import json
import re
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

from snowguard.errors import SnowguardError
from snowguard.redact import dumps_strict_json

_MARK_START = "<!-- snowguard:start -->"
_MARK_END = "<!-- snowguard:end -->"
_PROFILE_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_VALID_TARGETS = frozenset({"all", "claude", "vscode"})
_VALID_RUNNERS = frozenset({"auto", "snowguard", "uv", "python"})

_GITIGNORE_ENTRIES = (
    ".snowguard/",
    ".snowguard/cache/",
    ".snowguard/twin/",
    "connections.toml",
    "!connections.toml.example",
    "*.p8",
    "*.pem",
    "*.key",
    "*.pfx",
    "*.token",
)


def _resolve_runner(base: Path, runner: str) -> tuple[str, list[str]]:
    if runner == "uv" or (runner == "auto" and (base / "uv.lock").exists()):
        return "uv", ["run", "snowguard"]
    if runner == "python":
        return "python", ["-m", "snowguard"]
    if runner == "auto" and shutil.which("snowguard") is None:
        return "python", ["-m", "snowguard"]
    return "snowguard", []


_MCP_ALLOWED_TOOLS = (
    "mcp__snowguard-ro__snowflake_list_objects, "
    "mcp__snowguard-ro__snowflake_describe_table, "
    "mcp__snowguard-ro__snowflake_schema_pack, "
    "mcp__snowguard-ro__snowflake_check_sql, "
    "mcp__snowguard-ro__snowflake_explain_query, "
    "mcp__snowguard-ro__snowflake_preflight, "
    "mcp__snowguard-ro__snowflake_read_query, "
    "mcp__snowguard-ro__snowflake_doctor, "
    "mcp__snowguard-ro__snowflake_append_insight"
)
_DENY_RULES = [
    "Read(.env)",
    "Read(.env.*)",
    "Read(**/connections.toml)",
    "Read(**/config.toml)",
    "Read(**/.snowflake/config.toml)",
    "Read(**/*.p8)",
    "Read(**/*.pem)",
    "Read(**/*.key)",
    "Read(**/*.pfx)",
    "Read(**/*.token)",
    "Bash(*--no-r*)",
    "Bash(*--no-redact*)",
    "Bash(*--password*)",
    "Bash(*--ou*)",
    "Bash(*--out *)",
    "Bash(*--connections-file*)",
    "Bash(*snowguard snapshot*)",
    "Bash(*snowguard init*)",
    "Bash(*snowguard mcp*)",
]


def _skill_markdown(profile: str) -> str:
    return f"""---
name: snowflake-safe-query
description: Query and inspect Snowflake schemas, views, and SQL using snowguard. Use whenever the user asks about Snowflake databases, schemas, tables, views, or SQL queries.
allowed-tools: {_MCP_ALLOWED_TOOLS}
---

# Snowflake Query Workflow

1. Do not pause to ask the user to configure an external Snowflake MCP connector, and never ask for passwords or tokens.
2. If `mcp__snowguard-ro__*` tools are active in the session, call `snowflake_schema_pack`, `snowflake_check_sql` / `snowflake_preflight` / `snowflake_explain_query`, then `snowflake_read_query` (pass `format="compact"` for multi-row tabular results to save tokens).
3. Otherwise run `snowguard` via `Bash` using profile `{profile}` from `~/.snowflake/connections.toml`. Run each command standalone (no `cd`, `&&`, or pipes) so allow rules match:
   - Schema summary: `snowguard schema-pack --profile {profile}`
   - Static SQL check: `snowguard check-sql "<SQL>"`
   - Cost estimate: `snowguard explain --profile {profile} "<SQL>"`
   - Zero-scan load & RAM preflight: `snowguard preflight --profile {profile} "<SQL>"`
   - Read-only query: `snowguard query --profile {profile} --format markdown "<SQL>"`
   - Local test backend: `snowguard query --twin --format markdown "<SQL>"`
   - If `snowguard` is unavailable, stop and ask the user to install `snowguard` rather than running unguarded database CLIs.
4. Keep queries read-only (`SELECT`, `WITH`, `SHOW`, `DESCRIBE`, `EXPLAIN`) with `LIMIT <= 200`. Never pass `--password`, `--no-redact`, `insecure_mode`, or `disable_ocsp_checks`.
"""


def _claude_instructions_block(profile: str) -> str:
    return f"""## Snowflake Access

- Do not ask the user to configure an external Snowflake MCP connector, password, or token.
- When `mcp__snowguard-ro__*` tools are active, use `snowflake_schema_pack`, `snowflake_check_sql` / `snowflake_preflight` / `snowflake_explain_query`, and `snowflake_read_query` (`format="compact"` for multi-row results).
- Otherwise invoke `snowguard` standalone (no `cd`, `&&`, or pipes) via `Bash` using profile `{profile}` from `~/.snowflake/connections.toml`:
  - `snowguard schema-pack --profile {profile}`
  - `snowguard check-sql "<SQL>"`
  - `snowguard explain --profile {profile} "<SQL>"`
  - `snowguard preflight --profile {profile} "<SQL>"`
  - `snowguard query --profile {profile} --format markdown "<SQL>"`
  - `snowguard query --twin --format markdown "<SQL>"`
  - Snapshots (`snowguard snapshot ... --out .snowguard/twin`) must be run manually by the user outside agent tools.
  - If `snowguard` is unavailable, stop and ask the user to install `snowguard` rather than running unguarded database CLIs.
- Never disable TLS verification (`insecure_mode`, `disable_ocsp_checks`, `verify=False`), pass `--no-redact`, or read/edit `connections.toml` or private keys."""


def _copilot_instructions_block(profile: str) -> str:
    return f"""## Snowflake (`snowguard`)

- Use `snowguard` (`snowflake-connector-python>=4.8.1,<5.0.0`, OS `truststore`, `NO_PROXY` loopback) with profile `{profile}` from `~/.snowflake/connections.toml`.
- When `snowguard-ro` MCP tools are active, call `snowflake_schema_pack` before drafting SQL, `snowflake_check_sql` / `snowflake_preflight` before unfamiliar queries, and `snowflake_read_query` (`format="compact"` for multi-row tables). Via CLI, run `snowguard schema-pack --profile {profile}`, `snowguard check-sql` / `snowguard preflight --profile {profile}`, and `snowguard query --twin` for offline tests.
- Never pass `--password`, `--no-redact`, `insecure_mode`, `disable_ocsp_checks`, or `verify=False`, and never read/edit `connections.toml`, `.env`, or private keys via agent tools."""


def _write_text_if_changed(path: Path, content: str, *, dry_run: bool) -> str:
    existed = path.exists()
    if existed and path.read_text(encoding="utf-8") == content:
        return "unchanged"
    if not dry_run:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return "updated" if existed else "created"


def _upsert_managed_markdown(path: Path, body: str, *, dry_run: bool) -> str:
    block = f"{_MARK_START}\n{body.strip()}\n{_MARK_END}\n"
    if not path.exists():
        return _write_text_if_changed(path, block, dry_run=dry_run)
    existing = path.read_text(encoding="utf-8")
    pattern = re.compile(
        re.escape(_MARK_START) + r".*?" + re.escape(_MARK_END) + r"\r?\n?",
        re.DOTALL,
    )
    if pattern.search(existing):
        updated = pattern.sub(lambda _: block, existing, count=1)
    else:
        sep = "\n\n" if existing and not existing.endswith("\n\n") else ""
        if existing.endswith("\n") and not existing.endswith("\n\n"):
            sep = "\n"
        updated = existing + sep + block
    return _write_text_if_changed(path, updated, dry_run=dry_run)


def _merge_json_file(path: Path, mutator: Callable[[dict[str, Any]], None], *, dry_run: bool) -> str:
    existed = path.exists()
    data: dict[str, Any] = {}
    if existed:
        raw = path.read_text(encoding="utf-8").strip()
        if raw:
            parsed = json.loads(raw)
            if not isinstance(parsed, dict):
                raise SnowguardError(f"Expected JSON object in {path}")
            data = parsed
    before = dumps_strict_json(data, indent=2) + "\n"
    mutator(data)
    after = dumps_strict_json(data, indent=2) + "\n"
    if existed and before == after:
        return "unchanged"
    if not dry_run:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(after, encoding="utf-8")
    return "updated" if existed else "created"


def _append_unique_strings(target_list: list[Any], items: list[str]) -> None:
    seen = {str(x) for x in target_list}
    for item in items:
        if item not in seen:
            target_list.append(item)
            seen.add(item)


def _ensure_gitignore(path: Path, *, dry_run: bool) -> str:
    existing = path.read_text(encoding="utf-8") if path.exists() else ""
    lines = [line.strip() for line in existing.splitlines()]
    missing = [entry for entry in _GITIGNORE_ENTRIES if entry not in lines]
    if not missing and path.exists():
        return "unchanged"
    prefix = existing
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    addition = "\n# snowguard secrets and local cache\n" + "\n".join(missing) + "\n"
    return _write_text_if_changed(path, prefix + addition, dry_run=dry_run)


def init_workspace(
    root: Path,
    *,
    target: str = "all",
    profile: str = "readonly",
    runner: str = "auto",
    include_twin_mcp: bool = False,
    trust_mcp: bool = False,
    allow_shell: bool = False,
    dry_run: bool = False,
) -> list[dict[str, str]]:
    """Idempotently add Claude Code and/or VS Code snowguard config files into `root`."""
    if target not in _VALID_TARGETS:
        raise SnowguardError(f"Invalid target {target!r}; expected one of {sorted(_VALID_TARGETS)}.")
    if runner not in _VALID_RUNNERS:
        raise SnowguardError(f"Invalid runner {runner!r}; expected one of {sorted(_VALID_RUNNERS)}.")
    if not _PROFILE_RE.fullmatch(profile):
        raise SnowguardError(f"Invalid profile name {profile!r}: use letters, digits, _, -, or .")

    base = Path(root)
    cmd, prefix_args = _resolve_runner(base, runner)
    ro_args = [*prefix_args, "mcp", "--profile", profile, "--max-rows", "100"]
    twin_args = [*prefix_args, "mcp", "--twin"]
    runner_prefix = " ".join([cmd, *prefix_args]) if prefix_args else cmd
    hook_cmd = f"{runner_prefix} hook"
    results: list[dict[str, str]] = []

    def _rec(rel_path: str, action: str) -> None:
        results.append({"path": rel_path, "action": action})

    if target in {"all", "claude"}:
        _rec("CLAUDE.md", _upsert_managed_markdown(base / "CLAUDE.md", _claude_instructions_block(profile), dry_run=dry_run))
        skill_rel = ".claude/skills/snowflake-safe-query/SKILL.md"
        _rec(skill_rel, _write_text_if_changed(base / skill_rel, _skill_markdown(profile), dry_run=dry_run))

        def _mut_claude_settings(cfg: dict[str, Any]) -> None:
            if trust_mcp:
                enabled = cfg.setdefault("enabledMcpjsonServers", [])
                mcp_names = ["snowguard-ro", "snowguard-twin"] if include_twin_mcp else ["snowguard-ro"]
                _append_unique_strings(enabled, mcp_names)
            perms = cfg.setdefault("permissions", {})
            allow = perms.setdefault("allow", [])
            if allow_shell:
                _append_unique_strings(
                    allow,
                    [
                        f"Bash({runner_prefix} doctor)",
                        f"Bash({runner_prefix} profiles)",
                        f"Bash({runner_prefix} check-sql *)",
                        f"Bash({runner_prefix} schema-pack --profile {profile})",
                        f"Bash({runner_prefix} schema-pack --profile {profile} *)",
                        f"Bash({runner_prefix} explain --profile {profile} *)",
                        f"Bash({runner_prefix} preflight --profile {profile} *)",
                        f"Bash({runner_prefix} preflight --twin *)",
                        f"Bash({runner_prefix} query --profile {profile} *)",
                        f"Bash({runner_prefix} query --twin *)",
                    ],
                )
            deny = perms.setdefault("deny", [])
            _append_unique_strings(deny, _DENY_RULES)
            hooks = cfg.setdefault("hooks", {})
            pre_list = hooks.setdefault("PreToolUse", [])
            has_sg = any(
                any("snowguard hook" in str(h.get("command", "")) for h in entry.get("hooks", []))
                for entry in pre_list
                if isinstance(entry, dict)
            )
            if not has_sg:
                pre_list.append(
                    {
                        "matcher": "Bash|Read|Grep|Edit|Write|MultiEdit",
                        "hooks": [{"type": "command", "command": f"{hook_cmd} --format claude", "timeout": 10}],
                    }
                )

        _rec(".claude/settings.json", _merge_json_file(base / ".claude/settings.json", _mut_claude_settings, dry_run=dry_run))

        def _mut_root_mcp(cfg: dict[str, Any]) -> None:
            servers = cfg.setdefault("mcpServers", {})
            servers["snowguard-ro"] = {"command": cmd, "args": ro_args}
            if include_twin_mcp:
                servers["snowguard-twin"] = {"command": cmd, "args": twin_args}

        _rec(".mcp.json", _merge_json_file(base / ".mcp.json", _mut_root_mcp, dry_run=dry_run))

    if target in {"all", "vscode"}:
        def _mut_vscode_mcp(cfg: dict[str, Any]) -> None:
            servers = cfg.setdefault("servers", {})
            servers["snowguard-ro"] = {"type": "stdio", "command": cmd, "args": ro_args}
            if include_twin_mcp:
                servers["snowguard-twin"] = {"type": "stdio", "command": cmd, "args": twin_args}

        _rec(".vscode/mcp.json", _merge_json_file(base / ".vscode/mcp.json", _mut_vscode_mcp, dry_run=dry_run))

        def _mut_vscode_hook(cfg: dict[str, Any]) -> None:
            cfg.setdefault("version", 1)
            hooks = cfg.setdefault("hooks", {})
            pre_list = hooks.setdefault("preToolUse", [])
            has_sg = any(
                "snowguard hook" in str(entry.get("bash", "")) or "snowguard hook" in str(entry.get("powershell", ""))
                for entry in pre_list
                if isinstance(entry, dict)
            )
            if not has_sg:
                pre_list.append(
                    {
                        "type": "command",
                        "bash": f"{hook_cmd} --format vscode",
                        "powershell": f"{hook_cmd} --format vscode",
                        "timeoutSec": 10,
                    }
                )

        _rec(".github/hooks/snowguard-hooks.json", _merge_json_file(base / ".github/hooks/snowguard-hooks.json", _mut_vscode_hook, dry_run=dry_run))
        _rec(
            ".github/copilot-instructions.md",
            _upsert_managed_markdown(
                base / ".github/copilot-instructions.md",
                _copilot_instructions_block(profile),
                dry_run=dry_run,
            ),
        )

    _rec(".gitignore", _ensure_gitignore(base / ".gitignore", dry_run=dry_run))
    return results
