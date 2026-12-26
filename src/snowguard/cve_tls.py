"""CVE-2026-15925 driver enforcement, corporate OS TLS truststore & SSO loopback guard."""

from __future__ import annotations

import importlib.metadata
import importlib.util
import os
import re
import sys
import urllib.parse
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from snowguard.errors import SnowguardSecurityError

_SEMVER_PREFIX_RE = re.compile(r"^\s*(\d+)\.(\d+)(?:\.(\d+))?(.*)$")
_FINAL_TAIL_RE = re.compile(r"^(?:\.\d+)?(?:\+[A-Za-z0-9_.-]+)?\s*$")
_META_VERSION_RE = re.compile(r"^Version:\s*(.+?)\s*$", re.MULTILINE)
_TLS_INJECTED = False

UPGRADE_HINT = 'pip install "snowflake-connector-python>=4.8.1,<5.0.0"'

DEPENDENCY_SAFE_FLOORS: dict[str, tuple[tuple[int, int, int], str]] = {
    "duckdb": ((1, 4, 2), "CVE-2025-64429"),
    "pyarrow": ((26, 0, 1), "CVE-2026-25087/CVE-2026-92287/CVE-2026-111497"),
    "urllib3": ((2, 8, 0), "CVE-2026-21441/CVE-2026-44431/CVE-2026-97687"),
    "cryptography": ((49, 0, 0), "CVE-2026-26007/CVE-2026-34073/CVE-2026-39892/CVE-2026-69249"),
    "requests": ((2, 34, 2), "CVE-2026-25645"),
}


def _parse_version_strict(version: str) -> tuple[tuple[int, int, int], bool]:
    """Return `((major, minor, patch), is_prerelease)` rejecting non-numeric prefixes."""
    match = _SEMVER_PREFIX_RE.match(str(version or ""))
    if not match:
        raise SnowguardSecurityError(f"Unparseable package version: {version!r}")
    major = int(match.group(1))
    minor = int(match.group(2))
    patch = int(match.group(3) or 0)
    tail = match.group(4) or ""
    is_pre = not bool(_FINAL_TAIL_RE.fullmatch(tail))
    return (major, minor, patch), is_pre


def parse_semver(version: str) -> tuple[int, int, int]:
    """Parse leading `major.minor.patch` integers from a final PEP 440 version string."""
    ver, is_pre = _parse_version_strict(version)
    if is_pre:
        raise SnowguardSecurityError(f"Pre-release/dev package version rejected: {version!r}")
    return ver


def is_cve_2026_15925_vulnerable(version: str) -> bool:
    """Return True for versions affected by CVE-2026-15925 (3.17.4-3.18.0, 4.0.0-4.7.0, or pre)."""
    ver, is_pre = _parse_version_strict(version)
    if ((3, 17, 4) <= ver < (3, 18, 1)) or ((4, 0, 0) <= ver < (4, 7, 1)):
        return True
    return ver in {(3, 18, 1), (4, 7, 1)} and is_pre


def is_cve_2026_123859_vulnerable(version: str) -> bool:
    """Return True for versions affected by CVE-2026-123859 (<4.8.1, 5.0.0-5.1.x, or pre)."""
    ver, is_pre = _parse_version_strict(version)
    if ver < (4, 8, 1) or ((5, 0, 0) <= ver < (5, 2, 0)):
        return True
    return ver in {(4, 8, 1), (5, 2, 0)} and is_pre


def is_below_safe_floor(version: str) -> bool:
    """Return True if version is pre-release or below 4.8.1 (4.x) / 5.2.0 (5.x) safe floors."""
    ver, is_pre = _parse_version_strict(version)
    return is_pre or ver < (4, 8, 1) or ((5, 0, 0) <= ver < (5, 2, 0))


def _installed_package_version(dist_name: str) -> str | None:
    try:
        return importlib.metadata.version(dist_name)
    except importlib.metadata.PackageNotFoundError:
        return None


def verify_package_floor(
    dist_name: str,
    *,
    version: str | None = None,
    required: bool = False,
) -> str | None:
    """Verify an optional/transitive package meets DEPENDENCY_SAFE_FLOORS (rejecting pre-releases)."""
    entry = DEPENDENCY_SAFE_FLOORS.get(dist_name)
    if entry is None:
        return version
    min_ver, advisory = entry
    resolved = version if version is not None else _installed_package_version(dist_name)
    if resolved is None:
        if required:
            min_str = ".".join(str(x) for x in min_ver)
            raise SnowguardSecurityError(
                f"Required package {dist_name}>={min_str} is not installed ({advisory})."
            )
        return None
    ver, is_pre = _parse_version_strict(resolved)
    if is_pre or ver < min_ver:
        min_str = ".".join(str(x) for x in min_ver)
        raise SnowguardSecurityError(
            f"Blocked vulnerable/pre-release {dist_name}=={resolved} ({advisory}). "
            f'Upgrade with: pip install "{dist_name}>={min_str}"'
        )
    return resolved


def audit_installed_dependencies() -> list[dict[str, Any]]:
    """Audit all installed packages in DEPENDENCY_SAFE_FLOORS and return below-floor entries."""
    issues: list[dict[str, Any]] = []
    for dist_name, (min_ver, advisory) in DEPENDENCY_SAFE_FLOORS.items():
        resolved = _installed_package_version(dist_name)
        if resolved is None:
            continue
        try:
            ver, is_pre = _parse_version_strict(resolved)
            below = is_pre or ver < min_ver
        except SnowguardSecurityError:
            below = True
        if below:
            issues.append(
                {
                    "package": dist_name,
                    "version": resolved,
                    "minimum": ".".join(str(x) for x in min_ver),
                    "advisory": advisory,
                    "below_safe_floor": True,
                }
            )
    return issues


def verify_connector_cve_2026_15925(
    version: str | None = None,
    *,
    check_snowpark_v5_conflict: bool = True,
    snowpark_version: str | None = None,
) -> str:
    """Verify `snowflake-connector-python` and companion packages meet safe CVE floors."""
    resolved = version if version is not None else _installed_package_version("snowflake-connector-python")
    if resolved is None:
        raise SnowguardSecurityError(
            "snowflake-connector-python is not installed. "
            f"Install a patched driver with: {UPGRADE_HINT}"
        )
    if is_below_safe_floor(resolved):
        raise SnowguardSecurityError(
            f"Blocked vulnerable/unsupported snowflake-connector-python=={resolved} "
            f"(CVE-2026-15925 / CVE-2026-123859). Upgrade with: {UPGRADE_HINT}"
        )
    major = parse_semver(resolved)[0]
    if check_snowpark_v5_conflict and major >= 5:
        sp_ver = (
            snowpark_version
            if snowpark_version is not None
            else _installed_package_version("snowflake-snowpark-python")
        )
        if sp_ver is not None:
            raise SnowguardSecurityError(
                f"Detected snowflake-connector-python=={resolved} alongside "
                f"snowflake-snowpark-python=={sp_ver}. Snowpark requires <5.0.0; pin with: {UPGRADE_HINT}"
            )
    if version is None:
        for dep in ("urllib3", "cryptography", "requests", "pyarrow"):
            verify_package_floor(dep)
    return resolved


def scan_installed_connectors(roots: Sequence[Path]) -> list[dict[str, Any]]:
    """Scan directories for `*snowflake_connector_python*.dist-info/METADATA` installations."""
    findings: list[dict[str, Any]] = []
    seen: set[Path] = set()
    for root in roots:
        if not root.exists():
            continue
        for meta_path in root.rglob("METADATA"):
            parent_name = meta_path.parent.name.lower()
            if "snowflake_connector_python" not in parent_name or not parent_name.endswith(".dist-info"):
                continue
            resolved_meta = meta_path.resolve()
            if resolved_meta in seen:
                continue
            seen.add(resolved_meta)
            try:
                text = meta_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            match = _META_VERSION_RE.search(text)
            if not match:
                continue
            ver = match.group(1).strip()
            try:
                vuln = is_cve_2026_15925_vulnerable(ver)
                below = is_below_safe_floor(ver)
            except SnowguardSecurityError:
                vuln = False
                below = True
            findings.append(
                {
                    "version": ver,
                    "vulnerable_cve_2026_15925": vuln,
                    "below_safe_floor": below,
                    "path": str(meta_path.parent),
                }
            )
    findings.sort(key=lambda item: (not item["below_safe_floor"], item["path"]))
    return findings


def validate_tls_connect_kwargs(kwargs: Mapping[str, Any]) -> None:
    """Reject connection kwargs that weaken TLS hostname, certificate, or OCSP checks."""
    if kwargs.get("insecure_mode"):
        raise SnowguardSecurityError(
            "insecure_mode is forbidden by snowguard. Use configure_corporate_tls() (truststore) instead."
        )
    if kwargs.get("disable_ocsp_checks"):
        raise SnowguardSecurityError(
            "disable_ocsp_checks is forbidden by snowguard. Preserve full TLS/OCSP verification."
        )
    if kwargs.get("ocsp_fail_open") is True:
        raise SnowguardSecurityError(
            "ocsp_fail_open=True is forbidden by snowguard. Keep OCSP checks fail-closed."
        )
    if kwargs.get("verify") is False:
        raise SnowguardSecurityError(
            "verify=False is forbidden by snowguard. Trust your corporate CA via OS truststore."
        )


def default_connector_scan_roots() -> list[Path]:
    """Return common developer, uv, Conda, virtualenv, and Windows Python install roots."""
    home = Path.home()
    candidates = [
        home / "dev",
        home / ".conda",
        home / ".cache" / "uv",
        home / "anaconda3",
        home / "miniconda3",
        Path(sys.prefix),
    ]
    venv = os.environ.get("VIRTUAL_ENV")
    if venv:
        candidates.append(Path(venv))
    local_app = os.environ.get("LOCALAPPDATA")
    app_data = os.environ.get("APPDATA")
    if local_app:
        la = Path(local_app)
        candidates.extend([
            la / "py-dev",
            la / "uv",
            la / "anaconda3",
            la / "miniconda3",
            la / "Programs" / "Python",
        ])
    if app_data:
        candidates.append(Path(app_data) / "Python")
    return candidates


def _sanitize_proxy_url(raw_url: str) -> str:
    if not raw_url.strip():
        return ""
    parsed = urllib.parse.urlsplit(raw_url.strip())
    if not parsed.hostname:
        return "<configured>"
    scheme = parsed.scheme or "http"
    host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
    port = f":{parsed.port}" if parsed.port else ""
    return f"{scheme}://{host}{port}"


def inspect_managed_it_tls() -> dict[str, Any]:
    """Report truststore/keyring presence, sanitized proxy host, and broken CA bundle env paths."""
    raw_proxy = (
        os.environ.get("HTTPS_PROXY")
        or os.environ.get("https_proxy")
        or os.environ.get("HTTP_PROXY")
        or os.environ.get("http_proxy")
        or ""
    )
    ca_warnings: list[str] = []
    for var in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
        val = (os.environ.get(var) or "").strip()
        if val and not Path(val).is_file():
            ca_warnings.append(f"{var} points to missing file: {val}")
    return {
        "truststore_available": importlib.util.find_spec("truststore") is not None,
        "keyring_available": importlib.util.find_spec("keyring") is not None,
        "proxy_url": _sanitize_proxy_url(raw_proxy),
        "ca_bundle_warnings": ca_warnings,
    }


def configure_corporate_tls() -> tuple[bool, str]:
    """Idempotently inject OS native root certificates into Python's ssl module via truststore."""
    global _TLS_INJECTED
    if _TLS_INJECTED:
        return True, "OS TLS truststore already injected."
    try:
        import truststore

        truststore.inject_into_ssl()
        _TLS_INJECTED = True
        return True, "OS TLS truststore injected via truststore."
    except ImportError:
        if not os.environ.get("REQUESTS_CA_BUNDLE"):
            for var in ("SSL_CERT_FILE", "CURL_CA_BUNDLE"):
                val = (os.environ.get(var) or "").strip()
                if val and Path(val).is_file():
                    os.environ["REQUESTS_CA_BUNDLE"] = val
                    return False, f"truststore not installed; synced REQUESTS_CA_BUNDLE from {var}."
        return False, "truststore not installed; using default CA bundle (install snowguard[corporate])."
    except Exception as exc:  # pragma: no cover - runtime/OS specific
        return False, f"truststore injection unavailable ({exc}); using default CA bundle."


def ensure_sso_loopback_no_proxy() -> str:
    """Ensure localhost, 127.0.0.1, and ::1 bypass corporate proxies for externalbrowser SSO callbacks."""
    current = os.environ.get("NO_PROXY") or os.environ.get("no_proxy") or ""
    entries = [part.strip() for part in current.split(",") if part.strip()]
    lower_set = {entry.lower() for entry in entries}
    if "*" in lower_set:
        return current
    for host in ("localhost", "127.0.0.1", "::1"):
        if host not in lower_set:
            entries.append(host)
            lower_set.add(host)
    updated = ",".join(entries)
    os.environ["NO_PROXY"] = updated
    if "no_proxy" in os.environ:
        os.environ["no_proxy"] = updated
    return updated
