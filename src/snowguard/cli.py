"""Command-line interface for `snowguard` (`doctor`, `check-sql`, `query`, `mcp`, `hook`, `demo`)."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from snowguard import __version__
from snowguard.audit import read_safe_sql_input, write_private_text
from snowguard.bootstrap import init_workspace
from snowguard.cli_preflight import add_preflight_subparser, run_preflight_cmd
from snowguard.client import GuardedSnowflakeClient
from snowguard.config import GuardPolicy, list_profile_summaries
from snowguard.doctor import build_cli_doctor_report
from snowguard.errors import SnowguardError, SnowguardSecurityError
from snowguard.ide_hook import main_hook
from snowguard.mcp_http import serve_http
from snowguard.mcp_server import SnowguardMcpServer
from snowguard.redact import dumps_strict_json, scrub_text_pii
from snowguard.sql_guard import analyze_sql


def _reject_password_flag(argv: Sequence[str]) -> None:
    for arg in argv:
        if arg == "--password" or arg.startswith("--password="):
            raise SnowguardSecurityError(
                "Refusing --password CLI flag. Use externalbrowser SSO or RSA key-pair in connections.toml."
            )


def _read_sql_input(raw: str) -> tuple[str, str]:
    return read_safe_sql_input(raw, sys.stdin)


def _emit_output(
    text: str,
    out_path: str | None = None,
    *,
    excel_bom: bool = False,
    trailing_newline: bool = True,
) -> None:
    payload = text if (not trailing_newline or text.endswith("\n")) else text + "\n"
    if out_path:
        write_private_text(Path(out_path), payload, encoding="utf-8-sig" if excel_bom else "utf-8")
    else:
        sys.stdout.write(payload)


def _cmd_doctor(args: argparse.Namespace) -> int:
    roots = [Path(r) for r in args.scan_root] if args.scan_root else None
    conn_path = Path(args.connections_file) if args.connections_file else None
    report, all_safe = build_cli_doctor_report(
        scan_roots=roots,
        connections_file=conn_path,
        verify_live=bool(args.verify_live),
        profile=args.profile,
    )
    if args.json:
        print(dumps_strict_json(report, indent=2))
    else:
        status = "PASS" if all_safe else "FAIL"
        print(f"[snowguard {__version__}] CVE-2026-15925 / Dep Status: {status}")
        print(f"  Active driver     : {report['active_connector_version'] or 'not installed'}")
        print(f"  Readiness         : {report['readiness']}")
        print(
            f"  Scanned installs  : {report['scanned_installs_count']} "
            f"({len(report['vulnerable_installs'])} below safe floor)"
        )
        present = "present" if report["connections_file_exists"] else "absent"
        print(f"  config file       : {report['connections_file']} ({present})")
        print(f"  Default profile   : {report['default_profile'] or 'none'}")
        print(f"  truststore/keyring: {report['truststore_available']}/{report['keyring_available']}")
        print(f"  UV_NATIVE_TLS     : {report['uv_native_tls'] or 'unset'}")
        if report["proxy_url"]:
            print(f"  Proxy             : {report['proxy_url']}")
        if report["live_session_error"]:
            print(f"  FAIL: live session verification failed: {report['live_session_error']}")
        for dep in report["dependency_issues"]:
            print(f"  FAIL: {dep['package']}=={dep['version']} < {dep['minimum']} ({dep['advisory']})")
        for warn in [*report["permission_warnings"], *report["ca_bundle_warnings"]]:
            print(f"  WARN: {warn}")
        if report["role_missing_profiles"]:
            print(f"  WARN: profiles missing explicit role: {report['role_missing_profiles']}")
    return 0 if all_safe else 1


def _cmd_profiles(args: argparse.Namespace) -> int:
    conn_path = Path(args.connections_file) if args.connections_file else None
    summary = list_profile_summaries(conn_path)
    if args.json:
        print(dumps_strict_json(summary, indent=2))
    else:
        print(f"Config: {summary['config_file']} ({'present' if summary['exists'] else 'absent'})")
        for item in summary["profiles"]:
            mark = "*" if item["is_default"] else " "
            ready = "ok" if item["credential_file_ready"] else "missing-file"
            print(f" {mark} {item['name']}: auth={item['authenticator']} role={item['role'] or '-'} wh={item['warehouse'] or '-'} creds={ready}")
    return 0


def _cmd_check_sql(args: argparse.Namespace) -> int:
    sql_text, source = _read_sql_input(args.sql)
    findings = analyze_sql(sql_text, source=source)
    if args.json:
        print(dumps_strict_json({"source": source, "findings": [f.to_dict() for f in findings]}, indent=2))
    elif not findings:
        print(f"PASS: 0 static Snowflake issues in {source}")
    else:
        for f in findings:
            print(f"[{f.severity}] {f.rule_id} L{f.line} ({scrub_text_pii(f.target)}): {scrub_text_pii(f.title)}")
            print(f"  Fix: {scrub_text_pii(f.suggestion)}")
    return 1 if (args.strict and findings) else 0


def _build_client(args: argparse.Namespace, *, lazy_profile: bool = False) -> GuardedSnowflakeClient:
    use_twin = bool(args.twin or args.twin_dir)
    if use_twin and (args.profile or args.connections_file):
        raise SnowguardError(
            "Refusing mixed local (--twin/--twin-dir) and live (--profile/--connections-file) flags."
        )
    policy = GuardPolicy(
        max_rows=args.max_rows,
        redact_pii=not args.no_redact,
        block_select_star=args.block_select_star,
    )
    cache_ttl = int(getattr(args, "cache_ttl", 0) or 0)
    cache_dir_raw = getattr(args, "cache_dir", ".snowguard/cache")
    cache_dir = Path(cache_dir_raw) if cache_ttl > 0 else None
    if use_twin:
        twin_target: bool | str = args.twin_dir if args.twin_dir else True
        return GuardedSnowflakeClient(
            twin=twin_target, policy=policy, cache_dir=cache_dir, cache_ttl_seconds=cache_ttl
        )
    conn_path = Path(args.connections_file) if args.connections_file else None
    return GuardedSnowflakeClient(
        profile=args.profile,
        connections_file=conn_path,
        policy=policy,
        cache_dir=cache_dir,
        cache_ttl_seconds=cache_ttl,
        lazy_profile=lazy_profile,
    )


def _announce_backend(args: argparse.Namespace, client: GuardedSnowflakeClient) -> None:
    if not getattr(args, "json", False) and getattr(args, "format", None) != "json" and not getattr(args, "out", None):
        print(f"[snowguard] backend={client.backend_name}", file=sys.stderr)


def _cmd_init(args: argparse.Namespace) -> int:
    actions = init_workspace(
        Path(args.dir),
        target=args.target,
        profile=args.profile,
        runner=args.runner,
        include_twin_mcp=args.with_twin,
        trust_mcp=args.trust_mcp,
        allow_shell=args.allow_shell,
        dry_run=args.dry_run,
    )
    if args.json:
        print(dumps_strict_json({"target": args.target, "dry_run": args.dry_run, "files": actions}, indent=2))
    else:
        mode = " (dry-run)" if args.dry_run else ""
        print(f"snowguard init [{args.target}]{mode}:")
        for item in actions:
            print(f"  [{item['action']:<9}] {item['path']}")
    return 0


def _cmd_schema_pack(args: argparse.Namespace) -> int:
    tables = [t.strip() for t in args.tables.split(",") if t.strip()] if args.tables else None
    with _build_client(args) as client:
        _announce_backend(args, client)
        pack = client.schema_pack(tables=tables, max_tables=args.max_tables, search=args.search)
    body = dumps_strict_json(pack, indent=2) if args.json else pack["markdown"]
    _emit_output(body, args.out)
    return 0


def _cmd_explain(args: argparse.Namespace) -> int:
    sql_text, _ = _read_sql_input(args.sql)
    max_bytes = int(float(args.max_gb) * 1_000_000_000)
    with _build_client(args) as client:
        _announce_backend(args, client)
        report = client.explain(sql_text, max_bytes_assigned=max_bytes)
    if args.json:
        print(dumps_strict_json(report, indent=2))
    else:
        status = str(report.get("status") or ("pass" if report["cost_safe"] else "warn")).upper()
        print(f"[{status}] backend={report['backend']} cost_safe={report['cost_safe']}")
        if report["partitions_total"] is not None:
            print(f"  Partitions: {report['partitions_assigned']}/{report['partitions_total']} ({(report['partition_ratio'] or 0) * 100:.1f}%)")
        if report["bytes_assigned"] is not None:
            print(f"  Scan bytes: {report['bytes_assigned'] / 1e9:.2f} GB")
        for w in report["warnings"]:
            print(f"  WARN: {w}")
    return 1 if (args.strict and report.get("status", "pass" if report["cost_safe"] else "warn") != "pass") else 0


def _cmd_snapshot(args: argparse.Namespace) -> int:
    with _build_client(args) as client:
        _announce_backend(args, client)
        snap = client.snapshot(
            args.target,
            Path(args.out),
            name=args.name,
            fmt=args.format,
            max_rows=args.max_rows,
        )
    if args.json:
        print(dumps_strict_json(snap, indent=2))
    else:
        print(f"Exported {snap['row_count']} row(s) -> {snap['path']} (redacted={snap['redacted_columns']})")
    return 0


def _cmd_query(args: argparse.Namespace) -> int:
    sql_text, _ = _read_sql_input(args.sql)
    with _build_client(args) as client:
        _announce_backend(args, client)
        res = client.query(sql_text, params=args.param or None)
    if args.format == "csv":
        _emit_output(res.to_safe_csv(), args.out, excel_bom=args.excel_bom, trailing_newline=False)
    elif args.format == "markdown":
        _emit_output(res.to_markdown_table(), args.out)
    else:
        _emit_output(res.to_json(indent=2), args.out)
    return 0


def _cmd_mcp(args: argparse.Namespace) -> int:
    with _build_client(args, lazy_profile=True) as client:
        server = SnowguardMcpServer(client)
        if args.transport == "http":
            return serve_http(server, host=args.host, port=args.port)
        return server.serve_stdio()


def _cmd_demo() -> int:
    sample_bad_sql = (
        "SELECT * FROM ORDERS o "
        "JOIN STG_ORDER_EVENTS s ON o.ORDER_ID = s.ORDER_ID "
        "WHERE YEAR(o.ORDER_DATE) = 2026"
    )
    print(f"snowguard {__version__} offline demo")
    findings = analyze_sql(sample_bad_sql, source="<demo>")
    print(f"Static SQL findings ({len(findings)}):")
    for f in findings:
        print(f"  - [{f.severity}] {f.rule_id}: {f.title}")
    with GuardedSnowflakeClient(twin=True, policy=GuardPolicy(max_rows=5)) as client:
        res = client.query(
            "SELECT CUSTOMER_ID, CUSTOMER_NAME, CONTACT_EMAIL, PHONE_NUMBER, ACCOUNT_IBAN FROM CUSTOMERS"
        )
        print(f"\nQuery result ({res.backend}, redacted={res.redacted_columns}):")
        print(res.to_markdown_table())
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="snowguard", description="Snowflake policy client and MCP server.", allow_abbrev=False
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def _sub(name: str, **kw: str) -> argparse.ArgumentParser:
        return sub.add_parser(name, allow_abbrev=False, **kw)

    p_doc = _sub("doctor", help="Check CVE-2026-15925, TLS, proxy, and profile config.")
    p_doc.add_argument("--scan-root", action="append", default=[])
    p_doc.add_argument("--connections-file")
    p_doc.add_argument("--profile", help="Profile to validate when --verify-live is set.")
    p_doc.add_argument("--verify-live", action="store_true", help="Connect and verify active Snowflake identity.")
    p_doc.add_argument("--json", action="store_true")

    p_prof = _sub("profiles", help="List Snowflake profiles (metadata only, no secrets).")
    p_prof.add_argument("--connections-file")
    p_prof.add_argument("--json", action="store_true")

    p_sql = _sub("check-sql", help="Analyze inline SQL, a .sql file, or stdin (-).")
    p_sql.add_argument("sql")
    p_sql.add_argument("--strict", action="store_true")
    p_sql.add_argument("--json", action="store_true")

    def _add_conn_args(p: argparse.ArgumentParser, *, default_max_rows: int = 200) -> None:
        p.add_argument("--profile", help="Top-level profile name in connections.toml.")
        p.add_argument("--connections-file", help="Explicit path to connections.toml.")
        p.add_argument("--twin", action="store_true", help="Run against local DuckDB/SQLite backend.")
        p.add_argument("--twin-dir", help="Mount local Parquet/CSV folder into the local backend.")
        p.add_argument("--max-rows", type=int, default=default_max_rows)
        p.add_argument("--no-redact", action="store_true")
        p.add_argument("--block-select-star", action="store_true")

    p_init = _sub("init", help="Idempotently wire Claude Code and/or VS Code configs.")
    p_init.add_argument("--dir", default=".")
    p_init.add_argument("--target", choices=("all", "claude", "vscode"), default="all")
    p_init.add_argument("--profile", default="readonly")
    p_init.add_argument("--runner", choices=("auto", "snowguard", "uv", "python"), default="auto")
    p_init.add_argument("--with-twin", action="store_true", help="Also register snowguard-twin MCP.")
    p_init.add_argument("--trust-mcp", action="store_true", help="Add enabledMcpjsonServers in Claude settings.")
    p_init.add_argument("--allow-shell", action="store_true", help="Opt in to profile-pinned Bash allow rules.")
    p_init.add_argument("--dry-run", action="store_true")
    p_init.add_argument("--json", action="store_true")

    p_sp = _sub("schema-pack", help="Emit compact Markdown schema digest.")
    p_sp.add_argument("--tables", help="Comma-separated table names.")
    p_sp.add_argument("--max-tables", type=int, default=25)
    p_sp.add_argument("--search", help="Filter and rank tables/columns by keywords.")
    p_sp.add_argument("--out", help="Write schema digest to a UTF-8 file.")
    p_sp.add_argument("--json", action="store_true")
    _add_conn_args(p_sp)

    p_exp = _sub("explain", help="Compile-time cost preflight (EXPLAIN USING JSON).")
    p_exp.add_argument("sql")
    p_exp.add_argument("--max-gb", type=float, default=10.0)
    p_exp.add_argument("--strict", action="store_true")
    p_exp.add_argument("--json", action="store_true")
    _add_conn_args(p_exp)
    add_preflight_subparser(_sub, _add_conn_args)

    p_snap = _sub("snapshot", help="Export bounded PII-redacted dataset for offline twin.")
    p_snap.add_argument("target")
    p_snap.add_argument("--out", default=".snowguard/twin")
    p_snap.add_argument("--name")
    p_snap.add_argument("--format", choices=("auto", "parquet", "csv"), default="auto")
    p_snap.add_argument("--json", action="store_true")
    _add_conn_args(p_snap, default_max_rows=5000)

    p_q = _sub("query", help="Execute a guarded read-only SQL query (inline, file, or -).")
    p_q.add_argument("sql")
    p_q.add_argument("--format", choices=("json", "markdown", "csv"), default="markdown")
    p_q.add_argument("--param", action="append", default=[], help="Positional parameter bound to ? placeholder.")
    p_q.add_argument("--out", help="Write output directly to a UTF-8 file.")
    p_q.add_argument("--excel-bom", action="store_true", help="Prepend UTF-8 BOM for Windows Excel CSV.")
    p_q.add_argument("--cache-ttl", type=int, default=0, help="Local JSON cache TTL in seconds.")
    p_q.add_argument("--cache-dir", default=".snowguard/cache")
    _add_conn_args(p_q)

    p_mcp = _sub("mcp", help="Run stdio or local Streamable HTTP MCP server.")
    p_mcp.add_argument("--transport", choices=("stdio", "http"), default="stdio")
    p_mcp.add_argument("--host", default="127.0.0.1")
    p_mcp.add_argument("--port", type=int, default=8765)
    _add_conn_args(p_mcp)

    p_hook = _sub("hook", help="Evaluate an IDE preToolUse JSON event from stdin.")
    p_hook.add_argument("--format", choices=("vscode", "claude"), default="vscode")

    _sub("demo", help="Run offline SQL analyzer and redacted query demo.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    raw_argv = list(argv) if argv is not None else sys.argv[1:]
    try:
        _reject_password_flag(raw_argv)
        args = build_parser().parse_args(raw_argv)
        if args.command == "doctor":
            return _cmd_doctor(args)
        if args.command == "profiles":
            return _cmd_profiles(args)
        if args.command == "init":
            return _cmd_init(args)
        if args.command == "schema-pack":
            return _cmd_schema_pack(args)
        if args.command == "explain":
            return _cmd_explain(args)
        if args.command == "preflight":
            return run_preflight_cmd(args, read_sql_fn=_read_sql_input, build_client_fn=_build_client, announce_fn=_announce_backend, emit_fn=_emit_output)
        if args.command == "snapshot":
            return _cmd_snapshot(args)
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
        print(f"ERROR: {scrub_text_pii(str(exc))}", file=sys.stderr)
        return 2
    except Exception as exc:
        raw = scrub_text_pii(str(exc))
        msg = raw.splitlines()[0][:240] if raw else type(exc).__name__
        print(f"ERROR ({type(exc).__name__}): {msg}", file=sys.stderr)
        return 2
