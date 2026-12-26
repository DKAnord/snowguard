"""Local Streamable HTTP MCP transport with Host, Origin, and Bearer token checks."""

from __future__ import annotations

import contextlib
import hmac
import json
import os
import socket
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from snowguard import __version__
from snowguard.errors import SnowguardSecurityError
from snowguard.mcp_server import SnowguardMcpServer
from snowguard.redact import dumps_strict_json

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})
_ALLOWED_ORIGIN_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_MAX_BODY_BYTES = 1_048_576


def _extract_hostname(host_header: str) -> str:
    """Extract normalized hostname from an HTTP Host header (supports IPv6 brackets)."""
    raw = host_header.strip()
    if not raw:
        return ""
    if raw.startswith("["):
        end = raw.find("]")
        return raw[1:end].lower() if end != -1 else raw.lower()
    if raw.count(":") == 1:
        return raw.rsplit(":", 1)[0].strip().lower()
    return raw.lower()


def create_http_server(
    mcp: SnowguardMcpServer,
    host: str = "127.0.0.1",
    port: int = 8765,
    auth_token: str | None = None,
) -> ThreadingHTTPServer:
    """Build a loopback-default Streamable HTTP MCP server with Host, Origin, and Bearer checks."""
    token = auth_token if auth_token is not None else (os.environ.get("SNOWGUARD_MCP_TOKEN") or None)
    is_loopback = host.strip().lower() in _LOOPBACK_HOSTS
    if not is_loopback and not token:
        raise SnowguardSecurityError(
            "Refusing non-loopback HTTP MCP bind without SNOWGUARD_MCP_TOKEN set."
        )
    lock = threading.Lock()
    clean_host = host.strip("[]")

    class _DualStackHTTPServer(ThreadingHTTPServer):
        daemon_threads = True
        address_family = socket.AF_INET6 if ":" in clean_host else socket.AF_INET

    class _McpHttpHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 15

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(
            self,
            status: int,
            payload: Any,
            *,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            body = dumps_strict_json(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _send_empty(self, status: int) -> None:
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()

        def _authorize(self) -> bool:
            if is_loopback:
                req_host = _extract_hostname(self.headers.get("Host", ""))
                if req_host not in _ALLOWED_ORIGIN_HOSTS:
                    self._send_json(403, {"error": "Forbidden Host header"})
                    return False
            origin = self.headers.get("Origin")
            if origin:
                parsed_origin = (urllib.parse.urlparse(origin).hostname or "").lower()
                if parsed_origin not in _ALLOWED_ORIGIN_HOSTS:
                    self._send_json(403, {"error": "Forbidden Origin header"})
                    return False
            if token:
                auth_header = self.headers.get("Authorization", "")
                if not auth_header.startswith("Bearer "):
                    self._send_json(
                        401,
                        {"error": "Unauthorized"},
                        extra_headers={"WWW-Authenticate": "Bearer"},
                    )
                    return False
                provided = auth_header[7:].strip()
                if not hmac.compare_digest(provided, token):
                    self._send_json(
                        401,
                        {"error": "Unauthorized"},
                        extra_headers={"WWW-Authenticate": "Bearer"},
                    )
                    return False
            return True

        def do_GET(self) -> None:  # noqa: N802
            path = urllib.parse.urlsplit(self.path).path
            if path == "/health":
                if not self._authorize():
                    return
                self._send_json(
                    200,
                    {"status": "ok", "service": "snowguard", "version": __version__},
                )
                return
            if path == "/mcp":
                if not self._authorize():
                    return
                self._send_json(
                    405,
                    {"error": "SSE GET stream not enabled; use POST /mcp"},
                    extra_headers={"Allow": "POST, DELETE"},
                )
                return
            self._send_json(404, {"error": "Not found"})

        def do_DELETE(self) -> None:  # noqa: N802
            path = urllib.parse.urlsplit(self.path).path
            if path != "/mcp":
                self._send_json(404, {"error": "Not found"})
                return
            if not self._authorize():
                return
            self._send_json(200, {"status": "closed"})

        def do_POST(self) -> None:  # noqa: N802
            path = urllib.parse.urlsplit(self.path).path
            if path != "/mcp":
                self._send_json(404, {"error": "Not found"})
                return
            if not self._authorize():
                return
            raw_len = self.headers.get("Content-Length")
            try:
                content_len = int(raw_len) if raw_len is not None else -1
            except ValueError:
                content_len = -1
            if content_len <= 0:
                self._send_json(400, {"error": "Missing or invalid Content-Length"})
                return
            if content_len > _MAX_BODY_BYTES:
                self._send_json(413, {"error": "Request body too large"})
                return
            raw_body = self.rfile.read(content_len)
            try:
                payload = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                self._send_json(
                    400,
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32700, "message": "Parse error"},
                    },
                )
                return
            with lock, contextlib.redirect_stdout(sys.stderr):
                if isinstance(payload, dict):
                    resp = mcp.handle_request(payload)
                    if resp is None:
                        self._send_empty(202)
                    else:
                        self._send_json(200, resp)
                    return
                if isinstance(payload, list) and payload and all(isinstance(x, dict) for x in payload):
                    responses = [
                        r for item in payload if (r := mcp.handle_request(item)) is not None
                    ]
                    if not responses:
                        self._send_empty(202)
                    else:
                        self._send_json(200, responses)
                    return
            self._send_json(400, {"error": "Invalid JSON-RPC payload"})

    return _DualStackHTTPServer((clean_host, port), _McpHttpHandler)


def serve_http(
    mcp: SnowguardMcpServer,
    host: str = "127.0.0.1",
    port: int = 8765,
    auth_token: str | None = None,
) -> int:
    """Serve Streamable HTTP MCP requests until interrupted."""
    httpd = create_http_server(mcp, host=host, port=port, auth_token=auth_token)
    try:
        bound_host, bound_port = httpd.server_address[0], httpd.server_address[1]
        print(
            f"[snowguard {__version__}] MCP HTTP listening on http://{bound_host}:{bound_port}/mcp",
            file=sys.stderr,
        )
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0
