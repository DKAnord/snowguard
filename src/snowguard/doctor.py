"""CLI and redacted MCP doctor reporting (readiness, CVE floors, TLS & ACL summaries)."""

from __future__ import annotations

import importlib.metadata
import os
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from snowguard import __version__
from snowguard.config import (
    check_connections_file_permissions,
    default_connections_toml_path,
    list_profile_summaries,
    resolve_default_profile_name,
)
from snowguard.cve_tls import (
    audit_installed_dependencies,
    default_connector_scan_roots,
    inspect_managed_it_tls,
    is_below_safe_floor,
    scan_installed_connectors,
)
from snowguard.errors import SnowguardError, SnowguardSecurityError
from snowguard.redact import scrub_text_pii

if TYPE_CHECKING:
    from snowguard.client import GuardedSnowflakeClient


def _connector_status() -> tuple[str | None, bool]:
    try:
        ver = importlib.metadata.version("snowflake-connector-python")
        return ver, not is_below_safe_floor(ver)
    except importlib.metadata.PackageNotFoundError:
        return None, True


def build_cli_doctor_report(
    *,
    scan_roots: Sequence[Path] | None = None,
    connections_file: Path | None = None,
    verify_live: bool = False,
    profile: str | None = None,
) -> tuple[dict[str, Any], bool]:
    """Build detailed CLI doctor report including driver readiness and optional live check."""
    roots = list(scan_roots) if scan_roots else default_connector_scan_roots()
    scanned = scan_installed_connectors(roots)
    vuln = [item for item in scanned if item["below_safe_floor"]]
    active_ver, active_safe = _connector_status()
    conn_path = connections_file if connections_file else default_connections_toml_path()
    perm_warnings = check_connections_file_permissions(conn_path)
    tls_info = inspect_managed_it_tls()
    dep_issues = audit_installed_dependencies()
    default_prof = resolve_default_profile_name(conn_path)
    role_missing: list[str] = []
    token_caching: list[str] = []
    config_errors: list[str] = []
    if conn_path.exists():
        try:
            for item in list_profile_summaries(conn_path)["profiles"]:
                if not item.get("role_explicit"):
                    role_missing.append(str(item["name"]))
                if item.get("token_caching_enabled"):
                    token_caching.append(str(item["name"]))
        except SnowguardSecurityError as exc:
            config_errors.append(scrub_text_pii(str(exc)))
        except (OSError, SnowguardError):
            pass

    live_info: dict[str, Any] | None = None
    live_error: str | None = None
    if verify_live:
        from snowguard.client import GuardedSnowflakeClient

        target_prof = profile or default_prof
        if not target_prof:
            live_error = "No profile specified or resolved for --verify-live."
        else:
            try:
                with GuardedSnowflakeClient(profile=target_prof, connections_file=conn_path) as client:
                    live_info = client.verify_live_session()
            except Exception as exc:
                live_error = scrub_text_pii(str(exc))

    if live_info is not None:
        readiness = "live_verified"
    elif active_ver is not None:
        readiness = "driver_present_unverified"
    else:
        readiness = "offline_only"

    all_safe = active_safe and not vuln and not dep_issues and not config_errors and (live_error is None)
    report: dict[str, Any] = {
        "snowguard_version": __version__,
        "connector_installed": active_ver is not None,
        "active_connector_version": active_ver,
        "readiness": readiness,
        "cve_2026_15925_safe": active_safe and not vuln and not dep_issues,
        "vulnerable_installs": vuln,
        "dependency_issues": dep_issues,
        "config_errors": config_errors,
        "scanned_installs_count": len(scanned),
        "connections_file": str(conn_path),
        "connections_file_exists": conn_path.exists(),
        "default_profile": default_prof,
        "role_missing_profiles": role_missing,
        "token_caching_profiles": token_caching,
        "permission_warnings": perm_warnings,
        "uv_native_tls": os.environ.get("UV_NATIVE_TLS", ""),
        "no_proxy": os.environ.get("NO_PROXY", ""),
        "live_session_verified": live_info is not None,
        "live_session_error": live_error,
        **tls_info,
    }
    return report, all_safe


def build_mcp_doctor_report(client: GuardedSnowflakeClient) -> dict[str, Any]:
    """Return a redacted MCP doctor summary without exposing proxy hostnames or local paths."""
    ver, safe = _connector_status()
    conn_file = client._connections_file or default_connections_toml_path()
    if client._twin is not None:
        profile_ready = True
    else:
        try:
            client._resolve_profile()
            profile_ready = True
        except (SnowguardError, FileNotFoundError):
            profile_ready = False
    tls_info = inspect_managed_it_tls()
    raw_np = os.environ.get("NO_PROXY") or os.environ.get("no_proxy") or ""
    np_hosts = {part.strip().lower() for part in raw_np.split(",") if part.strip()}
    loopback_ready = "*" in np_hosts or {"localhost", "127.0.0.1", "::1"}.issubset(np_hosts)
    vuln_count = len([x for x in scan_installed_connectors(default_connector_scan_roots()) if x["below_safe_floor"]])
    return {
        "snowguard_version": __version__,
        "backend": client.backend_name,
        "connector_installed": ver is not None,
        "connector_version": ver,
        "connector_safe_cve_2026_15925": safe,
        "readiness": "driver_present_unverified" if ver is not None else "offline_only",
        "connections_file_exists": conn_file.exists(),
        "profile_ready": profile_ready,
        "proxy_configured": bool(tls_info["proxy_url"]),
        "loopback_no_proxy_ready": loopback_ready,
        "ca_bundle_warnings_count": len(tls_info["ca_bundle_warnings"]),
        "truststore_available": bool(tls_info["truststore_available"]),
        "keyring_available": bool(tls_info["keyring_available"]),
        "vulnerable_installs_count": vuln_count,
        "dependency_issues": audit_installed_dependencies(),
        "read_only": client.policy.read_only,
        "redact_pii": client.policy.redact_pii,
        "max_rows": client.policy.max_rows,
    }
