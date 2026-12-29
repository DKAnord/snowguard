"""IDE preToolUse hook blocking secret access, TLS bypasses, and unsafe SQL commands."""

from __future__ import annotations

import json
import re
import sys
from typing import Any

from snowguard.redact import dumps_strict_json

READ_TOOL_RE = re.compile(
    r"^(read|read_file|view_file|get_file|open_file|notebook_read|grep|grep_search|ripgrep|search|find_in_files)$",
    re.IGNORECASE,
)
EDIT_TOOL_RE = re.compile(r"(edit|create|write|replace|patch|insert_edit)", re.IGNORECASE)
SHELL_TOOL_RE = re.compile(
    r"(powershell|bash|terminal|shell|execute|run_in_terminal)", re.IGNORECASE
)

SECRET_FILE_RE = re.compile(
    r"""(\.streamlit[/\\]+secrets\.toml"""
    r"""|(?:^|[\s"'/\\=@])(?:\.?snowflake[/\\]+)?config\.toml(?!\.example(?=["'\s/\\]|$))(?=["'\s]|$)"""
    r"""|(?:^|[\s"'/\\=@])connections\.toml(?!\.example(?=["'\s/\\]|$))(?=["'\s]|$)"""
    r"""|(?:^|[\s"'/\\=@])[^"'\s/\\=@]+\.(?:p8|pem|key|pfx|token)(?=["'\s]|$)"""
    r"""|(?:^|[\s"'/\\=@])\.env(?!\.example(?=["'\s/\\]|$))(?:\.[A-Za-z0-9_.-]+)?(?=["'\s]|$))""",
    re.IGNORECASE,
)
UNSAFE_SHELL_RE = re.compile(
    r"(--password(?:\s|=)|--no-r[A-Za-z-]*\b|insecure_mode|disable_ocsp_checks|"
    r"ocsp_fail_open\s*=\s*true|verify_session\s*=\s*false|verify\s*=\s*False|"
    r"--connections-file\b|\bDROP\s+(?:TABLE|DATABASE|SCHEMA|(?:MATERIALIZED\s+)?VIEW|DYNAMIC\s+TABLE|STAGE|STREAM|TASK)\b|"
    r"\bALTER\s+ACCOUNT\b|"
    r"\bTRUNCATE\s+(?:TABLE\s+)?(?:IF\s+EXISTS\s+)?[A-Za-z_])",
    re.IGNORECASE,
)
SNOWGUARD_CMD_RE = re.compile(r"(?:\bsnowguard\b|snowguard\.cli\b)", re.IGNORECASE)
SNOWGUARD_UNSAFE_ARG_RE = re.compile(
    r"(?:snowguard(?:\.cli)?\s+(?:snapshot|init|mcp)\b|(?:^|\s)--ou[A-Za-z-]*(?:\s|=)|"
    r"(?:^|\s)--connections-file\b|[;&|`<>]|[\r\n]|\\[rn]|\$\(|--profile\b[\s\S]*--profile\b)",
    re.IGNORECASE,
)
FORCE_GIT_ADD_RE = re.compile(r"git\s+add\b[^\r\n]*(?:\s-f\b|\s--force\b)", re.IGNORECASE)
PROTECTED_GIT_TARGET_RE = re.compile(
    r"""((?:^|[\s"'/\\])\.env(?:\.[A-Za-z0-9_.-]+)?(?=$|[\s"'])|secrets\.toml"""
    r"""|\.snowflake[/\\]+config\.toml(?!\.example)"""
    r"""|connections\.toml(?!\.example)|\.(?:p8|pem|key|pfx|token)(?=$|[\s"'])"""
    r"""|\.(?:csv|xlsx|xlsb|xlsm|parquet)(?=$|[\s"']))""",
    re.IGNORECASE,
)


def _serialize_args(raw_args: Any) -> str:
    if raw_args is None:
        return ""
    if isinstance(raw_args, str):
        try:
            return dumps_strict_json(json.loads(raw_args))
        except ValueError:
            return raw_args
    try:
        return dumps_strict_json(raw_args)
    except (TypeError, ValueError):
        return str(raw_args)


def evaluate_tool_event(event: dict[str, Any]) -> tuple[bool, str | None]:
    """Return `(allowed, denial_reason)` for a VS Code or Claude Code preToolUse event."""
    tool_name = str(event.get("toolName") or event.get("tool_name") or "")
    raw_args = event.get("toolArgs")
    if raw_args is None:
        raw_args = event.get("toolInput")
    if raw_args is None:
        raw_args = event.get("tool_input")
    args_text = _serialize_args(raw_args)

    if READ_TOOL_RE.search(tool_name) and SECRET_FILE_RE.search(args_text):
        return (
            False,
            "Snowguard policy: reading .env, connections.toml, secrets.toml, or private keys is blocked.",
        )

    if EDIT_TOOL_RE.search(tool_name) and SECRET_FILE_RE.search(args_text):
        return (
            False,
            "Snowguard policy: editing .env, connections.toml, secrets.toml, or private keys is blocked.",
        )

    if SHELL_TOOL_RE.search(tool_name):
        if FORCE_GIT_ADD_RE.search(args_text) and PROTECTED_GIT_TARGET_RE.search(args_text):
            return (
                False,
                "Snowguard policy: force-adding secrets, keys, or data exports to Git is blocked.",
            )
        if SECRET_FILE_RE.search(args_text):
            return (
                False,
                "Snowguard policy: referencing .env, connections.toml, config.toml, secrets.toml, or private keys/tokens is blocked.",
            )
        if UNSAFE_SHELL_RE.search(args_text):
            return (
                False,
                "Snowguard policy: blocked --password, --no-redact, TLS bypass, DROP, or TRUNCATE command.",
            )
        if SNOWGUARD_CMD_RE.search(args_text) and SNOWGUARD_UNSAFE_ARG_RE.search(args_text):
            return (
                False,
                "Snowguard policy: blocked shell chaining, redirection, --out, or snapshot/init/mcp via agent shell.",
            )

    return True, None


def run_hook_cli(raw_stdin: str, *, fmt: str = "vscode") -> tuple[int, str, str]:
    """Evaluate a hook event from stdin (fail-closed on malformed non-empty JSON)."""
    if not raw_stdin.strip():
        return 0, "", ""
    try:
        event = json.loads(raw_stdin)
    except json.JSONDecodeError:
        reason = "Snowguard policy: malformed hook payload rejected (fail-closed)."
        if fmt == "claude":
            return 2, "", reason + "\n"
        return 0, dumps_strict_json({"permissionDecision": "deny", "permissionDecisionReason": reason}) + "\n", ""
    if not isinstance(event, dict):
        reason = "Snowguard policy: non-object hook payload rejected (fail-closed)."
        if fmt == "claude":
            return 2, "", reason + "\n"
        return 0, dumps_strict_json({"permissionDecision": "deny", "permissionDecisionReason": reason}) + "\n", ""

    allowed, reason = evaluate_tool_event(event)
    if allowed or not reason:
        return 0, "", ""
    if fmt == "claude":
        return 2, "", reason + "\n"
    payload = {"permissionDecision": "deny", "permissionDecisionReason": reason}
    return 0, dumps_strict_json(payload) + "\n", ""


def main_hook(fmt: str = "vscode") -> int:
    code, out, err = run_hook_cli(sys.stdin.read(), fmt=fmt)
    if out:
        sys.stdout.write(out)
    if err:
        sys.stderr.write(err)
    return code
