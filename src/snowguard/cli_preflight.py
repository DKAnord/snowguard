"""CLI subparser and MCP tool adapter for `snowguard preflight` / `snowflake_preflight`."""

from __future__ import annotations

import argparse
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from snowguard.errors import SnowguardError
from snowguard.preflight import WAREHOUSE_CREDITS_PER_HOUR, PreflightBudget

if TYPE_CHECKING:
    from snowguard.client import GuardedSnowflakeClient

PREFLIGHT_TOOL_DEF: dict[str, Any] = {
    "name": "snowflake_preflight",
    "description": (
        "Run zero-scan 2D Snowflake warehouse scan, partition pruning, credit, and client "
        "Wire/Arrow/Pandas RAM preflight (GREEN/AMBER/RED) without fetching table rows."
    ),
    "annotations": {"readOnlyHint": True, "destructiveHint": False},
    "inputSchema": {
        "type": "object",
        "properties": {
            "sql": {"type": "string"},
            "params": {
                "type": "array",
                "description": "Optional positional query parameters bound to ? placeholders.",
                "items": {"type": ["string", "number", "boolean", "null"]},
            },
            "max_scan_mb": {"type": "number", "default": 500.0},
            "max_client_rows": {"type": "integer", "default": 250000},
            "max_client_ram_mb": {"type": "number", "default": 256.0},
            "max_credits": {"type": "number", "default": 0.25},
            "warehouse_size": {
                "type": "string",
                "enum": list(WAREHOUSE_CREDITS_PER_HOUR),
                "default": "XSMALL",
            },
            "vpn_mbps": {"type": "number", "default": 200.0},
            "format": {"type": "string", "enum": ["json", "markdown"], "default": "json"},
        },
        "required": ["sql"],
    },
}


def call_mcp_preflight(client: GuardedSnowflakeClient, args: Any) -> dict[str, Any]:
    """Validate MCP `snowflake_preflight` arguments and return SQL-free report payload."""
    if not isinstance(args, dict):
        raise SnowguardError("Invalid tool arguments: expected a JSON object.")
    raw_sql = args.get("sql")
    if not isinstance(raw_sql, str) or not raw_sql.strip():
        raise SnowguardError("Missing or invalid 'sql': expected a non-empty SQL string.")
    raw_params = args.get("params")
    if raw_params is not None and not isinstance(raw_params, list):
        raise SnowguardError("Invalid 'params': expected a JSON array of positional scalar values.")
    fmt = str(args.get("format") or "json").lower()
    if fmt not in {"json", "markdown"}:
        raise SnowguardError(f"Unsupported format {fmt!r}; expected 'json' or 'markdown'.")
    budget = PreflightBudget.from_mapping(args)
    report = client.preflight(raw_sql, params=raw_params, budget=budget)
    if fmt == "markdown":
        return {
            "markdown": report.to_markdown(),
            "severity": report.severity,
            "blocked": report.blocked,
            "sql_sha256": report.sql_sha256,
        }
    return report.to_dict()


def add_preflight_subparser(
    sub_factory: Callable[..., argparse.ArgumentParser],
    add_conn_args_fn: Callable[[argparse.ArgumentParser], None],
) -> None:
    """Register `snowguard preflight` on the root CLI parser (`allow_abbrev=False`)."""
    p_pf = sub_factory(
        "preflight",
        help="Zero-scan 2D warehouse scan & client Wire/Arrow/Pandas RAM preflight.",
    )
    p_pf.add_argument("sql", help="Prepared SQL query (inline, @file, .sql path, or -).")
    p_pf.add_argument("--param", action="append", default=[], help="Positional parameter bound to ? placeholder.")
    p_pf.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    p_pf.add_argument("--json", action="store_true", help="Emit strict JSON preflight report to stdout.")
    p_pf.add_argument("--strict", action="store_true", help="Exit 1 when severity reaches RED (or --fail-on).")
    p_pf.add_argument("--fail-on", choices=("red", "amber"), default="red")
    p_pf.add_argument("--out", help="Write output to a private UTF-8 file (0600 on POSIX).")
    p_pf.add_argument("--max-scan-mb", default="500.0")
    p_pf.add_argument("--max-client-rows", default="250000")
    p_pf.add_argument("--max-client-ram-mb", default="256.0")
    p_pf.add_argument("--max-credits", default="0.25")
    p_pf.add_argument(
        "--warehouse-size",
        default="XSMALL",
        choices=tuple(WAREHOUSE_CREDITS_PER_HOUR),
    )
    p_pf.add_argument("--vpn-mbps", default="200.0")
    add_conn_args_fn(p_pf)


def run_preflight_cmd(
    args: argparse.Namespace,
    *,
    read_sql_fn: Callable[[str], tuple[str, str]],
    build_client_fn: Callable[[argparse.Namespace], GuardedSnowflakeClient],
    announce_fn: Callable[[argparse.Namespace, GuardedSnowflakeClient], None],
    emit_fn: Callable[..., None],
) -> int:
    """Execute `snowguard preflight` CLI command and enforce `--strict` exit code."""
    budget = PreflightBudget.from_mapping(
        {
            "max_scan_mb": args.max_scan_mb,
            "max_client_rows": args.max_client_rows,
            "max_client_ram_mb": args.max_client_ram_mb,
            "max_credits": args.max_credits,
            "warehouse_size": args.warehouse_size,
            "vpn_mbps": args.vpn_mbps,
        }
    )
    sql_text, _ = read_sql_fn(args.sql)
    with build_client_fn(args) as client:
        announce_fn(args, client)
        report = client.preflight(sql_text, params=args.param or None, budget=budget)

    as_json = bool(args.json or args.format == "json")
    if as_json:
        body = report.to_json(indent=2)
    elif args.format == "markdown":
        body = report.to_markdown()
    else:
        lines = list(report.headsup_lines)
        for f in report.findings:
            lines.append(f"  - [{f['severity']}] {f['rule']} ({f['dimension']} / {f['target']}): {f['message']}")
        body = "\n".join(lines)
    emit_fn(body, args.out)

    if not args.strict:
        return 0
    if args.fail_on == "amber":
        return 1 if report.severity in {"AMBER", "RED"} else 0
    return 1 if report.blocked else 0
