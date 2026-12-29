"""snowguard: Snowflake Python wrapper with TLS/version checks, SQL analysis, and stdio MCP."""

from __future__ import annotations

__version__ = "0.7.2"

from snowguard.bootstrap import init_workspace
from snowguard.client import GuardedSnowflakeClient, QueryResult
from snowguard.config import ConnectionProfile, GuardPolicy, load_connections_toml
from snowguard.cve_tls import (
    configure_corporate_tls,
    ensure_sso_loopback_no_proxy,
    is_below_safe_floor,
    is_cve_2026_15925_vulnerable,
    is_cve_2026_123859_vulnerable,
    scan_installed_connectors,
    validate_tls_connect_kwargs,
    verify_connector_cve_2026_15925,
    verify_package_floor,
)
from snowguard.errors import SnowguardError, SnowguardPolicyError, SnowguardSecurityError
from snowguard.preflight import PreflightBudget, PreflightReport
from snowguard.sql_guard import SqlFinding, analyze_sql, enforce_sql_policy

__all__ = [
    "ConnectionProfile",
    "GuardPolicy",
    "GuardedSnowflakeClient",
    "PreflightBudget",
    "PreflightReport",
    "QueryResult",
    "SnowguardError",
    "SnowguardPolicyError",
    "SnowguardSecurityError",
    "SqlFinding",
    "__version__",
    "analyze_sql",
    "configure_corporate_tls",
    "enforce_sql_policy",
    "ensure_sso_loopback_no_proxy",
    "init_workspace",
    "is_below_safe_floor",
    "is_cve_2026_123859_vulnerable",
    "is_cve_2026_15925_vulnerable",
    "load_connections_toml",
    "scan_installed_connectors",
    "validate_tls_connect_kwargs",
    "verify_connector_cve_2026_15925",
    "verify_package_floor",
]
