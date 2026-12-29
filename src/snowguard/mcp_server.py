"""JSON-RPC 2.0 `stdio` MCP server backed by `GuardedSnowflakeClient`."""

from __future__ import annotations

import contextlib
import json
import secrets
import sys
from collections import OrderedDict
from typing import Any, TextIO

from snowguard import __version__
from snowguard.cli_preflight import PREFLIGHT_TOOL_DEF, call_mcp_preflight
from snowguard.client import GuardedSnowflakeClient
from snowguard.doctor import build_mcp_doctor_report
from snowguard.errors import SnowguardError
from snowguard.redact import dumps_strict_json, scrub_text_pii
from snowguard.sql_guard import analyze_sql

INSIGHTS_URI = "memo://snowguard/insights"
_PROTOCOL_VERSION = "2024-11-05"
_SUPPORTED_PROTOCOLS = ("2024-11-05", "2025-03-26", "2025-06-18")


def _negotiate_protocol(requested: Any) -> str:
    if isinstance(requested, str) and requested in _SUPPORTED_PROTOCOLS:
        return requested
    if isinstance(requested, str) and requested.strip():
        return _SUPPORTED_PROTOCOLS[-1]
    return _PROTOCOL_VERSION

_RO_ANNOTATIONS = {"readOnlyHint": True, "destructiveHint": False}
_MEMO_ANNOTATIONS = {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False}

TOOL_DEFS: list[dict[str, Any]] = [
    {
        "name": "snowflake_list_objects",
        "description": "List databases, schemas, or tables with exclusion filtering applied.",
        "annotations": _RO_ANNOTATIONS,
        "inputSchema": {
            "type": "object",
            "properties": {
                "kind": {
                    "type": "string",
                    "enum": ["databases", "schemas", "tables", "views", "semantic_views"],
                    "default": "tables",
                },
                "database": {"type": "string"},
                "schema": {"type": "string"},
            },
        },
    },
    {
        "name": "snowflake_describe_table",
        "description": "Describe a table or Snowflake Semantic View and flag auto-redacted PII columns.",
        "annotations": _RO_ANNOTATIONS,
        "inputSchema": {
            "type": "object",
            "properties": {
                "table_name": {"type": "string"},
                "object_kind": {"type": "string", "enum": ["table", "semantic_view"], "default": "table"},
            },
            "required": ["table_name"],
        },
    },
    {
        "name": "snowflake_check_sql",
        "description": "Run local static Snowflake SQL checks (SG001-SG006) without executing queries.",
        "annotations": _RO_ANNOTATIONS,
        "inputSchema": {
            "type": "object",
            "properties": {"sql": {"type": "string"}},
            "required": ["sql"],
        },
    },
    {
        "name": "snowflake_read_query",
        "description": "Execute a guarded read-only SQL query with auto-LIMIT and PII redaction.",
        "annotations": _RO_ANNOTATIONS,
        "inputSchema": {
            "type": "object",
            "properties": {
                "sql": {"type": "string"},
                "params": {
                    "type": "array",
                    "description": "Optional positional query parameters bound to ? placeholders.",
                    "items": {"type": ["string", "number", "boolean", "null"]},
                },
                "format": {"type": "string", "enum": ["json", "markdown", "compact"], "default": "json"},
            },
            "required": ["sql"],
        },
    },
    {
        "name": "snowflake_doctor",
        "description": "Report CVE-2026-15925 driver compliance, TLS mode, and active backend.",
        "annotations": _RO_ANNOTATIONS,
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "snowflake_append_insight",
        "description": "Record an analytical insight into the session memo://snowguard/insights resource.",
        "annotations": _MEMO_ANNOTATIONS,
        "inputSchema": {
            "type": "object",
            "properties": {"insight": {"type": "string"}},
            "required": ["insight"],
        },
    },
    {
        "name": "snowflake_schema_pack",
        "description": "Return a compact Markdown schema digest tagging [PII] and [STAGING] tables.",
        "annotations": _RO_ANNOTATIONS,
        "inputSchema": {
            "type": "object",
            "properties": {
                "tables": {"type": "array", "items": {"type": "string"}},
                "database": {"type": "string"},
                "schema": {"type": "string"},
                "max_tables": {"type": "integer", "default": 25},
                "search": {"type": "string"},
            },
        },
    },
    {
        "name": "snowflake_explain_query",
        "description": "Run compile-time cost preflight (EXPLAIN USING JSON or Twin).",
        "annotations": _RO_ANNOTATIONS,
        "inputSchema": {
            "type": "object",
            "properties": {
                "sql": {"type": "string"},
                "max_bytes_gb": {"type": "number", "default": 10.0},
            },
            "required": ["sql"],
        },
    },
    PREFLIGHT_TOOL_DEF,
]


_MAX_SESSIONS = 64


class SnowguardMcpServer:
    """Minimal, auditable MCP server exposing 9 read-only Snowflake tools with session isolation."""

    def __init__(self, client: GuardedSnowflakeClient) -> None:
        self.client = client
        self._session_insights: OrderedDict[str, list[str]] = OrderedDict()

    def _insights_for(self, session_id: str, *, create: bool = False) -> list[str]:
        existing = self._session_insights.get(session_id)
        if existing is not None:
            self._session_insights.move_to_end(session_id)
            return existing
        if not create:
            return []
        bucket: list[str] = []
        self._session_insights[session_id] = bucket
        while len(self._session_insights) > _MAX_SESSIONS:
            self._session_insights.popitem(last=False)
        return bucket

    def drop_session(self, session_id: str) -> None:
        """Delete session-scoped insights state when a session expires or closes."""
        self._session_insights.pop(session_id, None)

    def _doctor_payload(self) -> dict[str, Any]:
        return build_mcp_doctor_report(self.client)

    def _call_tool(
        self, name: str, args: Any, *, session_id: str = "stdio"
    ) -> tuple[dict[str, Any], bool]:
        try:
            if not isinstance(args, dict):
                raise SnowguardError("Invalid tool arguments: expected a JSON object.")
            if name == "snowflake_preflight":
                return call_mcp_preflight(self.client, args), False
            if name == "snowflake_list_objects":
                items = self.client.list_objects(
                    kind=str(args.get("kind") or "tables"),
                    database=args.get("database"),
                    schema=args.get("schema"),
                )
                return {"objects": items}, False
            if name == "snowflake_describe_table":
                if str(args.get("object_kind") or "table") == "semantic_view":
                    return self.client.describe_semantic_view(str(args["table_name"])), False
                cols = self.client.describe_table(str(args["table_name"]))
                return {"table": args["table_name"], "columns": cols}, False
            if name == "snowflake_check_sql":
                findings = [f.to_dict() for f in analyze_sql(str(args["sql"]))]
                return {"findings": findings, "count": len(findings)}, False
            if name == "snowflake_read_query":
                raw_params = args.get("params")
                params = raw_params if isinstance(raw_params, list) else None
                res = self.client.query(str(args["sql"]), params=params)
                fmt = args.get("format")
                if fmt == "markdown":
                    return {"markdown": res.to_markdown_table(), "row_count": res.row_count}, False
                if fmt == "compact":
                    return {
                        "columns": res.columns,
                        "rows": [[r.get(c) for c in res.columns] for r in res.rows],
                        "row_count": res.row_count,
                        "truncated": res.truncated,
                        "completeness": res.completeness,
                        "redacted_columns": res.redacted_columns,
                    }, False
                return res.to_dict(), False
            if name == "snowflake_doctor":
                return self._doctor_payload(), False
            if name == "snowflake_append_insight":
                note = str(args["insight"]).strip()[:2_000]
                if self.client.policy.redact_pii and note:
                    note = scrub_text_pii(note)
                bucket = self._insights_for(session_id, create=True)
                if note:
                    bucket.append(note)
                    while len(bucket) > 100:
                        bucket.pop(0)
                return {"uri": INSIGHTS_URI, "total_insights": len(bucket)}, False
            if name == "snowflake_schema_pack":
                tables_arg = args.get("tables")
                table_list = [str(t) for t in tables_arg] if isinstance(tables_arg, list) else None
                pack = self.client.schema_pack(
                    tables=table_list,
                    database=args.get("database"),
                    schema=args.get("schema"),
                    max_tables=min(max(1, int(args.get("max_tables") or 25)), 200),
                    search=args.get("search"),
                )
                return pack, False
            if name == "snowflake_explain_query":
                max_bytes = int(float(args.get("max_bytes_gb") or 10.0) * 1_000_000_000)
                return self.client.explain(str(args["sql"]), max_bytes_assigned=max_bytes), False
            return {"error": f"Unknown tool: {name}"}, True
        except (SnowguardError, KeyError, ValueError, FileNotFoundError) as exc:
            cid = secrets.token_hex(6)
            msg = scrub_text_pii(str(exc)) if self.client.policy.redact_pii else str(exc)
            return {"error": msg, "error_type": type(exc).__name__, "correlation_id": cid}, True
        except Exception as exc:
            cid = secrets.token_hex(6)
            scrubbed = scrub_text_pii(str(exc)) if self.client.policy.redact_pii else str(exc)
            safe_msg = scrubbed.splitlines()[0][:240] if scrubbed else type(exc).__name__
            return {
                "error": f"Database/execution error: {safe_msg}",
                "error_type": type(exc).__name__,
                "correlation_id": cid,
            }, True

    def handle_request(
        self, request: dict[str, Any], *, session_id: str = "stdio"
    ) -> dict[str, Any] | None:
        """Process one JSON-RPC 2.0 request and return a response dict (or None for notifications)."""
        method = request.get("method")
        req_id = request.get("id")
        raw_params = request.get("params")

        if req_id is None or (isinstance(method, str) and method.startswith("notifications/")):
            return None
        if raw_params is not None and not isinstance(raw_params, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: expected JSON object"},
            }
        params = raw_params or {}
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": _negotiate_protocol(params.get("protocolVersion")),
                    "capabilities": {"tools": {}, "resources": {}},
                    "serverInfo": {"name": "snowguard", "version": __version__},
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}
        if method == "prompts/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": []}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOL_DEFS}}
        if method == "tools/call":
            tool_name = str(params.get("name") or "")
            raw_args = params.get("arguments")
            tool_args = {} if raw_args is None else raw_args
            payload, is_err = self._call_tool(tool_name, tool_args, session_id=session_id)
            text = (
                payload["markdown"]
                if not is_err and "markdown" in payload
                else dumps_strict_json(payload)
            )
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": text}],
                    "isError": is_err,
                },
            }
        if method == "resources/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "resources": [
                        {
                            "uri": INSIGHTS_URI,
                            "name": "Snowguard Session Insights",
                            "mimeType": "text/markdown",
                        }
                    ]
                },
            }
        if method == "resources/read":
            uri = str(params.get("uri") or "")
            if uri != INSIGHTS_URI:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32002, "message": f"Resource not found: {uri}"},
                }
            notes = self._insights_for(session_id, create=False)
            body = "\n".join(f"- {item}" for item in notes) or "_No insights recorded yet._"
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"contents": [{"uri": uri, "mimeType": "text/markdown", "text": body}]},
            }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def serve_stdio(
        self,
        inp: TextIO | None = None,
        out: TextIO | None = None,
        err: TextIO | None = None,
    ) -> int:
        """Serve line-delimited JSON-RPC 2.0 requests on stdin/stdout."""
        src = inp if inp is not None else sys.stdin
        dst = out if out is not None else sys.stdout
        err_dst = err if err is not None else sys.stderr
        for line in src:
            raw = line.strip()
            if not raw:
                continue
            try:
                req = json.loads(raw)
            except ValueError as exc:
                err_resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
                dst.write(dumps_strict_json(err_resp) + "\n")
                dst.flush()
                continue
            if not isinstance(req, dict):
                continue
            try:
                with contextlib.redirect_stdout(err_dst):
                    resp = self.handle_request(req)
            except Exception as exc:
                cid = secrets.token_hex(6)
                req_id = req.get("id")
                resp = (
                    None
                    if req_id is None
                    else {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32603,
                            "message": f"Internal error ({type(exc).__name__}, correlation_id={cid})",
                        },
                    }
                )
            if resp is not None:
                dst.write(dumps_strict_json(resp) + "\n")
                dst.flush()
        return 0
