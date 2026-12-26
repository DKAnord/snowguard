"""Tests for CVE-2026-15925 enforcement, TLS truststore, NO_PROXY & connections.toml."""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import patch

import pytest

from snowguard.config import (
    ConnectionProfile,
    GuardPolicy,
    load_connections_toml,
)
from snowguard.cve_tls import (
    ensure_sso_loopback_no_proxy,
    is_below_safe_floor,
    is_cve_2026_15925_vulnerable,
    scan_installed_connectors,
    validate_tls_connect_kwargs,
    verify_connector_cve_2026_15925,
)
from snowguard.errors import SnowguardError, SnowguardSecurityError


@pytest.mark.parametrize(
    ("version", "expected_vuln", "expected_below_floor"),
    [
        ("3.17.3", False, True),
        ("3.17.4", True, True),
        ("3.18.0", True, True),
        ("3.18.1", False, True),
        ("4.0.0", True, True),
        ("4.7.0", True, True),
        ("4.7.1", False, True),
        ("4.8.0", False, True),
        ("4.8.1", False, False),
        ("4.8.1rc1", False, True),
        ("4.9.0", False, False),
        ("5.0.0", False, True),
        ("5.1.9", False, True),
        ("5.2.0", False, False),
        ("5.4.0", False, False),
    ],
)
def test_cve_2026_15925_version_matrix(
    version: str, expected_vuln: bool, expected_below_floor: bool
) -> None:
    assert is_cve_2026_15925_vulnerable(version) is expected_vuln
    assert is_below_safe_floor(version) is expected_below_floor


def test_verify_connector_floor_and_snowpark_v5_conflict() -> None:
    assert verify_connector_cve_2026_15925(version="4.8.1") == "4.8.1"
    assert verify_connector_cve_2026_15925(version="5.4.0", snowpark_version=None) == "5.4.0"

    with pytest.raises(SnowguardSecurityError, match="CVE-2026-123859"):
        verify_connector_cve_2026_15925(version="4.7.1")

    with pytest.raises(SnowguardSecurityError, match="CVE-2026-15925"):
        verify_connector_cve_2026_15925(version="4.7.0")

    with pytest.raises(SnowguardSecurityError, match="CVE-2026-15925"):
        verify_connector_cve_2026_15925(version="3.18.0")

    with pytest.raises(SnowguardSecurityError, match="Snowpark requires <5.0.0"):
        verify_connector_cve_2026_15925(version="5.4.0", snowpark_version="1.40.0")

    with (
        pytest.raises(SnowguardSecurityError, match="not installed"),
        patch("snowguard.cve_tls._installed_package_version", return_value=None),
    ):
        verify_connector_cve_2026_15925()


def test_scan_installed_connectors_finds_vulnerable_and_safe(tmp_path: Path) -> None:
    vuln_dir = tmp_path / "env_old" / "snowflake_connector_python-4.6.0.dist-info"
    vuln_dir.mkdir(parents=True)
    (vuln_dir / "METADATA").write_text("Name: snowflake-connector-python\nVersion: 4.6.0\n", encoding="utf-8")

    safe_dir = tmp_path / "env_new" / "snowflake_connector_python-4.8.1.dist-info"
    safe_dir.mkdir(parents=True)
    (safe_dir / "METADATA").write_text("Name: snowflake-connector-python\nVersion: 4.8.1\n", encoding="utf-8")

    results = scan_installed_connectors([tmp_path, tmp_path / "missing_dir"])
    assert len(results) == 2
    assert results[0]["version"] == "4.6.0"
    assert results[0]["vulnerable_cve_2026_15925"] is True
    assert results[0]["below_safe_floor"] is True
    assert results[1]["version"] == "4.8.1"
    assert results[1]["vulnerable_cve_2026_15925"] is False


def test_tls_kwargs_and_no_proxy_loopback_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    validate_tls_connect_kwargs({"account": "acct-demo", "user": "analyst@example.invalid"})
    for bad in (
        {"insecure_mode": True},
        {"disable_ocsp_checks": True},
        {"verify": False},
    ):
        with pytest.raises(SnowguardSecurityError):
            validate_tls_connect_kwargs(bad)

    monkeypatch.setenv("NO_PROXY", ".corp.example")
    updated = ensure_sso_loopback_no_proxy()
    assert ".corp.example" in updated
    assert "localhost" in updated
    assert "127.0.0.1" in updated
    assert os.environ["NO_PROXY"] == updated


def test_connections_toml_parsing_nesting_and_password_rejection(tmp_path: Path) -> None:
    valid_toml = tmp_path / "connections.toml"
    valid_toml.write_text(
        '[readonly]\n'
        'account = "org-acct"\n'
        'user = "analyst@example.invalid"\n'
        'authenticator = "externalbrowser"\n'
        'role = "ANALYST_RO"\n'
        'warehouse = "COMPUTE_WH"\n',
        encoding="utf-8",
    )
    profiles = load_connections_toml(valid_toml)
    assert "readonly" in profiles
    prof = profiles["readonly"]
    assert isinstance(prof, ConnectionProfile)
    params = prof.to_connect_params()
    assert params["authenticator"] == "externalbrowser"
    assert params["client_store_temporary_credential"] is True
    assert params["role"] == "ANALYST_RO"
    assert params["session_parameters"]["STATEMENT_TIMEOUT_IN_SECONDS"] == 30
    assert params["session_parameters"]["ABORT_DETACHED_QUERY"] is True
    assert params["session_parameters"]["QUERY_TAG"] == "snowguard:readonly"

    nested_toml = tmp_path / "nested.toml"
    nested_toml.write_text(
        '[connections.readonly]\naccount = "org-acct"\nuser = "a@example.invalid"\n',
        encoding="utf-8",
    )
    with pytest.raises(SnowguardError, match="nested \\[connections"):
        load_connections_toml(nested_toml)

    pw_toml = tmp_path / "pw.toml"
    pw_toml.write_text(
        '[readonly]\naccount = "org-acct"\nuser = "a@example.invalid"\npassword = "plain-secret"\n',
        encoding="utf-8",
    )
    with pytest.raises(SnowguardSecurityError, match="plaintext 'password'"):
        load_connections_toml(pw_toml)

    policy = GuardPolicy(exclude_tables=("tmp_",))
    assert policy.is_excluded("TMP_EVENTS", "table") is True
    assert policy.is_excluded("ORDERS", "table") is False
