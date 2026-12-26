"""Command-line interface for `snowguard` (`doctor`, `check-sql`, `query`, `mcp`, `hook`, `demo`)."""

from __future__ import annotations

import argparse
import importlib.metadata
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from snowguard import __version__
from snowguard.client import GuardedSnowflakeClient
from snowguard.config import (
    GuardPolicy,
    check_connections_file_permissions,
    default_connections_toml_path,
)
from snowguard.cve_tls import (
    is_below_safe_floor,
    scan_installed_connectors,
)
from snowguard.errors import SnowguardError, SnowguardSecurityError
from snowguard.ide_hook import main_hook
from snowguard.mcp_server import SnowguardMcpServer
from snowguard.redact import dumps_strict_json
from snowguard.sql_guard import analyze_sql


def _reject_password_flag(argv: Sequence[str]) -> None:
    for arg in argv:
        if arg == "--password" or arg.startswith("--password="):
            raise SnowguardSecurityError(
                "Refusing --password CLI flag. Use externalbrowser SSO or RSA key-pair in connections.toml."
            )


def _default_scan_roots() -> list[Path]:
    home = Path.home()
    candidates = [home / "dev", home / ".conda", home / ".cache" / "uv"]
    local_app = os.environ.get("LOCALAPPDATA")
    app_data = os.environ.get("APPDATA")
    if local_app:
        candidates.extend([Path(local_app) / "py-dev", Path(local_app) / "uv"])
    if app_data:
        candidates.append(Path(app_data) / "Python")
    return candidates


def _cmd_doctor(args: argparse.Namespace) -> int:
    roots = [Path(r) for r in args.scan_root] if args.scan_root else _default_scan_roots()
    scanned = scan_installed_connectors(roots)
    vuln = [item for item in scanned if item["below_safe_floor"]]
    try:
        active_ver = importlib.metadata.version("snowflake-connector-python")
        active_safe = not is_below_safe_floor(active_ver)
    except importlib.metadata.PackageNotFoundError:
        active_ver = None
        active_safe = True

    conn_path = Path(args.connections_file) if args.connections_file else default_connections_toml_path()
    perm_warnings = check_connections_file_permissions(conn_path)
    report = {
        "snowguard_version": __version__,
        "active_connector_version": active_ver,
        "cve_2026_15925_safe": active_safe and not vuln,
        "vulnerable_installs": vuln,
        "scanned_installs_count": len(scanned),
        "connections_file": str(conn_path),
        "connections_file_exists": conn_path.exists(),
        "permission_warnings": perm_warnings,
        "uv_native_tls": os.environ.get("UV_NATIVE_TLS", ""),
        "no_proxy": os.environ.get("NO_PROXY", ""),
    }
    if args.json:
        print(dumps_strict_json(report, indent=2))
    else:
        status = "PASS" if report["cve_2026_15925_safe"] else "FAIL"
        print(f"[snowguard {__version__}] CVE-2026-15925 Status: {status}")
        print(f"  Active driver     : {active_ver or 'not installed'}")
        print(f"  Scanned installs  : {len(scanned)} ({len(vuln)} below safe floor)")
        print(f"  connections.toml  : {conn_path} ({'present' if conn_path.exists() else 'absent'})")
        print(f"  UV_NATIVE_TLS     : {report['uv_native_tls'] or 'unset'}")
        for warn in perm_warnings:
            print(f"  WARN: {warn}")
    return 0 if report["cve_2026_15925_safe"] else 1


def _cmd_check_sql(args: argparse.Namespace) -> int:
    sql_text = args.sql
    source = "<inline>"
    maybe_path = Path(sql_text)
    if maybe_path.is_file():
        source = str(maybe_path)
        sql_text = maybe_path.read_text(encoding="utf-8")
    findings = analyze_sql(sql_text, source=source)
    if args.json:
        print(dumps_strict_json({"source": source, "findings": [f.to_dict() for f in findings]}, indent=2))
    elif not findings:
        print(f"PASS: 0 static Snowflake issues in {source}")
    else:
        for f in findings:
            print(f"[{f.severity}] {f.rule_id} L{f.line} ({f.target}): {f.title}")
            print(f"  Fix: {f.suggestion}")
    return 1 if (args.strict and findings) else 0


def _build_client(args: argparse.Namespace) -> GuardedSnowflakeClient:
    policy = GuardPolicy(
        max_rows=args.max_rows,
        redact_pii=not args.no_redact,
        block_select_star=args.block_select_star,
    )
    if args.twin:
        twin_target: bool | str = args.twin_dir if args.twin_dir else True
        return GuardedSnowflakeClient(twin=twin_target, policy=policy)
    conn_path = Path(args.connections_file) if args.connections_file else None
    return GuardedSnowflakeClient(profile=args.profile, connections_file=conn_path, policy=policy)


def _cmd_query(args: argparse.Namespace) -> int:
    with _build_client(args) as client:
        res = client.query(args.sql)
    if args.format == "csv":
        sys.stdout.write(res.to_safe_csv())
    elif args.format == "markdown":
        print(res.to_markdown_table())
    else:
        print(res.to_json(indent=2))
    return 0


def _cmd_mcp(args: argparse.Namespace) -> int:
    with _build_client(args) as client:
        return SnowguardMcpServer(client).serve_stdio()


def _cmd_demo() -> int:
    sample_bad_sql = (
        "SELECT * FROM FACT_ORDERS f "
        "JOIN STG_SHIPMENTS s ON f.ORDER_ID = s.ORDER_ID "
        "WHERE YEAR(f.ORDER_DATE) = 2026"
    )
    print(f"=== snowguard v{__version__} Offline Demo ($0 DuckDB/SQLite Twin) ===")
    findings = analyze_sql(sample_bad_sql, source="<demo>")
    print(f"1. Static SQL Analyzer caught {len(findings)} issue(s):")
    for f in findings:
        print(f"   - [{f.severity}] {f.rule_id}: {f.title}")
    with GuardedSnowflakeClient(twin=True, policy=GuardPolicy(max_rows=5)) as client:
        res = client.query(
            "SELECT CUSTOMER_ID, CUSTOMER_NAME, CONTACT_EMAIL, ACCOUNT_IBAN FROM DIM_CUSTOMERS"
        )
        print(f"\n2. Guarded Twin Query ({res.backend}, auto-redacted={res.redacted_columns}):")
        print(res.to_markdown_table())
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="snowguard", description="Hardened Snowflake wrapper & MCP server.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_doc = sub.add_parser("doctor", help="Check CVE-2026-15925, corporate TLS & connections.toml.")
    p_doc.add_argument("--scan-root", action="append", default=[])
    p_doc.add_argument("--connections-file")
    p_doc.add_argument("--json", action="store_true")

    p_sql = sub.add_parser("check-sql", help="Analyze inline SQL or a .sql file (SG001-SG006).")
    p_sql.add_argument("sql")
    p_sql.add_argument("--strict", action="store_true")
    p_sql.add_argument("--json", action="store_true")

    def _add_conn_args(p: argparse.ArgumentParser) -> None:
        p.add_argument("--profile", help="Top-level profile name in connections.toml.")
        p.add_argument("--connections-file", help="Explicit path to connections.toml.")
        p.add_argument("--twin", action="store_true", help="Run against $0 offline DuckDB/SQLite twin.")
        p.add_argument("--twin-dir", help="Mount local Parquet/CSV folder into the offline twin.")
        p.add_argument("--max-rows", type=int, default=200)
        p.add_argument("--no-redact", action="store_true")
        p.add_argument("--block-select-star", action="store_true")

    p_q = sub.add_parser("query", help="Execute a guarded read-only SQL query.")
    p_q.add_argument("sql")
    p_q.add_argument("--format", choices=("json", "markdown", "csv"), default="markdown")
    _add_conn_args(p_q)

    p_mcp = sub.add_parser("mcp", help="Run zero-dependency stdio MCP server.")
    _add_conn_args(p_mcp)

    p_hook = sub.add_parser("hook", help="Evaluate an IDE preToolUse JSON event from stdin.")
    p_hook.add_argument("--format", choices=("vscode", "claude"), default="vscode")

    sub.add_parser("demo", help="Run $0 offline SQL analyzer + redacted Twin demo.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    raw_argv = list(argv) if argv is not None else sys.argv[1:]
    try:
        _reject_password_flag(raw_argv)
        args = build_parser().parse_args(raw_argv)
        if args.command == "doctor":
            return _cmd_doctor(args)
        if args.command == "check-sql":
            return _cmd_check_sql(args)
        if args.command == "query":
            return _cmd_query(args)
        if args.command == "mcp":
            return _cmd_mcp(args)
        if args.command == "hook":
            return main_hook(fmt=args.format)
        if args.command == "demo":
            return _cmd_demo()
        return 1
    except SnowguardError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
