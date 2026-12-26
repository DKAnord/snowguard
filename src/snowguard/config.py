"""Zero-secret `connections.toml` loader, profile validation, and guardrail policy models."""

from __future__ import annotations

import os
import stat
import subprocess
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from snowguard.errors import SnowguardError, SnowguardSecurityError

_FORBIDDEN_CREDENTIAL_KEYS = ("password", "passcode", "token", "private_key", "private_key_file_pwd")


def _load_private_key_der(key_path: Path, passphrase: str | None = None) -> bytes:
    """Load an encrypted or unencrypted PEM private key into DER bytes for Snowflake."""
    try:
        from cryptography.hazmat.backends import default_backend
        from cryptography.hazmat.primitives import serialization
    except ImportError as exc:
        raise SnowguardError(
            "cryptography is required to load private_key_path. Install snowguard[snowflake]."
        ) from exc
    pwd = passphrase.encode("utf-8") if passphrase else None
    key_obj = serialization.load_pem_private_key(
        key_path.read_bytes(),
        password=pwd,
        backend=default_backend(),
    )
    return key_obj.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


@dataclass(frozen=True)
class ConnectionProfile:
    """Normalized Snowflake connection profile sourced from `connections.toml` or kwargs."""

    name: str
    account: str
    user: str
    authenticator: str = "externalbrowser"
    role: str | None = None
    warehouse: str | None = None
    database: str | None = None
    schema: str | None = None
    private_key_path: Path | None = None
    token_file_path: Path | None = None
    client_store_temporary_credential: bool = True
    statement_timeout_seconds: int = 30
    login_timeout_seconds: int = 30
    network_timeout_seconds: int = 60
    query_tag: str = "snowguard"
    abort_detached_query: bool = True
    ocsp_fail_open: bool = False
    disable_secondary_roles: bool = True
    verify_session: bool = True
    inject_os_truststore: bool = True

    def to_connect_params(self) -> dict[str, Any]:
        """Build safe kwargs for `snowflake.connector.connect(...)`."""
        params: dict[str, Any] = {
            "account": self.account, "user": self.user,
            "ocsp_fail_open": self.ocsp_fail_open, "arrow_number_to_decimal": True,
        }
        if self.login_timeout_seconds > 0:
            params["login_timeout"] = self.login_timeout_seconds
        if self.network_timeout_seconds > 0:
            params["network_timeout"] = self.network_timeout_seconds
        for key in ("role", "warehouse", "database", "schema"):
            val = getattr(self, key)
            if val:
                params[key] = val

        session_params: dict[str, Any] = {
            "ABORT_DETACHED_QUERY": self.abort_detached_query,
            "QUERY_TAG": f"{self.query_tag}:{self.name}",
        }
        if self.statement_timeout_seconds > 0:
            session_params["STATEMENT_TIMEOUT_IN_SECONDS"] = self.statement_timeout_seconds
        params["session_parameters"] = session_params

        if self.private_key_path is not None:
            if not self.private_key_path.exists():
                raise FileNotFoundError(f"Private key file not found: {self.private_key_path}")
            passphrase = os.environ.get("SNOWFLAKE_PRIVATE_KEY_PASSPHRASE")
            params["private_key"] = _load_private_key_der(self.private_key_path, passphrase)
        elif self.token_file_path is not None or (self.authenticator or "").upper() in {
            "PROGRAMMATIC_ACCESS_TOKEN",
            "OAUTH",
        }:
            if self.token_file_path is None:
                raise SnowguardSecurityError(
                    f"Authenticator {self.authenticator!r} requires token_file_path in "
                    "connections.toml (inline plaintext token is blocked)."
                )
            if not self.token_file_path.is_file():
                raise FileNotFoundError(f"Token file not found: {self.token_file_path}")
            if not self.token_file_path.read_text(encoding="utf-8").strip():
                raise SnowguardSecurityError(f"Token file is empty: {self.token_file_path}")
            auth = (
                self.authenticator
                if (self.authenticator and self.authenticator.lower() != "externalbrowser")
                else "PROGRAMMATIC_ACCESS_TOKEN"
            )
            params["authenticator"] = auth
            params["token_file_path"] = str(self.token_file_path)
        elif (self.authenticator or "").upper() == "SNOWFLAKE_JWT":
            raise SnowguardSecurityError(
                "Authenticator 'SNOWFLAKE_JWT' requires private_key_path in connections.toml."
            )
        else:
            params["authenticator"] = self.authenticator or "externalbrowser"
            params["client_store_temporary_credential"] = self.client_store_temporary_credential
        return params


@dataclass(frozen=True)
class GuardPolicy:
    """Execution, cost-cap, redaction, and discovery exclusion policy for Snowflake access."""

    read_only: bool = True
    allow_write: bool = False
    max_rows: int = 200
    max_result_bytes: int = 250_000
    redact_pii: bool = True
    block_select_star: bool = False
    exclude_databases: tuple[str, ...] = ("SNOWFLAKE", "TEMP", "TMP")
    exclude_schemas: tuple[str, ...] = ("INFORMATION_SCHEMA", "TEMP", "TMP")
    exclude_tables: tuple[str, ...] = ()
    audit_log_path: Path | None = None

    def is_excluded(self, name: str, kind: str) -> bool:
        """Return True if an object name matches case-insensitive exclusion substrings."""
        low = name.lower()
        patterns = {
            "database": self.exclude_databases,
            "schema": self.exclude_schemas,
            "table": self.exclude_tables,
        }.get(kind, ())
        return any(pat.lower() in low for pat in patterns if pat)


def default_connections_toml_path() -> Path:
    """Resolve `SNOWFLAKE_CONNECTIONS_FILE`, `connections.toml`, or fallback `config.toml`."""
    env_file = (os.environ.get("SNOWFLAKE_CONNECTIONS_FILE") or "").strip()
    if env_file:
        return Path(env_file).expanduser()
    sf_home = os.environ.get("SNOWFLAKE_HOME")
    base_dir = Path(sf_home).expanduser() if sf_home else (Path.home() / ".snowflake")
    conn_toml = base_dir / "connections.toml"
    cfg_toml = base_dir / "config.toml"
    if not conn_toml.exists() and cfg_toml.exists():
        return cfg_toml
    return conn_toml


def _extract_profile_sections(toml_path: Path, raw: dict[str, Any]) -> dict[str, Any]:
    if toml_path.name.lower() == "config.toml":
        nested = raw.get("connections")
        return nested if isinstance(nested, dict) else {}
    nested = raw.get("connections")
    if isinstance(nested, dict) and any(isinstance(v, dict) for v in nested.values()):
        raise SnowguardError(
            "Invalid connections.toml structure: found nested [connections.<name>] section. "
            "Use top-level [<name>] headers in connections.toml (only config.toml nests [connections.<name>])."
        )
    return raw


def resolve_default_profile_name(path: Path | None = None) -> str | None:
    """Resolve default profile from env vars, config.toml `default_connection_name`, `default`, or sole profile."""
    env_prof = (
        os.environ.get("SNOWFLAKE_DEFAULT_CONNECTION_NAME")
        or os.environ.get("SNOWFLAKE_CONNECTION_NAME")
        or ""
    ).strip()
    if env_prof:
        return env_prof
    toml_path = Path(path) if path is not None else default_connections_toml_path()
    if not toml_path.exists():
        return None
    try:
        with toml_path.open("rb") as fh:
            raw = tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError):
        return None
    cfg_default = str(raw.get("default_connection_name") or "").strip()
    if cfg_default:
        return cfg_default
    try:
        sections = _extract_profile_sections(toml_path, raw)
    except SnowguardError:
        return None
    names = [k for k, v in sections.items() if isinstance(v, dict)]
    if "default" in names:
        return "default"
    if len(names) == 1:
        return names[0]
    return None


_WIN_BROAD_PRINCIPALS = (
    "everyone:",
    "builtin\\users:",
    "nt authority\\authenticated users:",
)


def _check_windows_icacls_output(target: Path, output: str) -> list[str]:
    """Flag broad Windows ACL grants parsed from `icacls` output."""
    warnings: list[str] = []
    for line in output.splitlines():
        low = line.strip().lower()
        for principal in _WIN_BROAD_PRINCIPALS:
            if principal in low and "(n)" not in low:
                label = principal.rstrip(":")
                warnings.append(
                    f"{target} grants Windows ACL access to '{label}'; restrict permissions to the owner account."
                )
                break
    return warnings


def _check_single_file_permissions(target: Path) -> list[str]:
    if not target.exists():
        return []
    if os.name == "nt":
        try:
            proc = subprocess.run(
                ["icacls", str(target)],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return [f"Could not inspect Windows ACL permissions for {target}."]
        if proc.returncode != 0:
            return [f"Could not inspect Windows ACL permissions for {target}."]
        return _check_windows_icacls_output(target, proc.stdout)
    mode = stat.S_IMODE(target.stat().st_mode)
    if mode & 0o077:
        return [
            f"{target} has overly permissive mode {oct(mode)}; recommend `chmod 600 {target}`."
        ]
    return []


def check_connections_file_permissions(path: Path) -> list[str]:
    """Return permission warnings if `connections.toml` or referenced keys/tokens are broadly readable."""
    if not path.exists():
        return []
    warnings = _check_single_file_permissions(path)
    try:
        with path.open("rb") as fh:
            raw = tomllib.load(fh)
        sections = _extract_profile_sections(path, raw)
    except (OSError, tomllib.TOMLDecodeError, SnowguardError):
        return warnings
    for section in sections.values():
        if not isinstance(section, dict):
            continue
        for key in ("private_key_path", "private_key_file", "token_file_path"):
            val = section.get(key)
            if not val:
                continue
            ref_path = Path(str(val)).expanduser()
            if ref_path.is_file():
                warnings.extend(_check_single_file_permissions(ref_path))
    return warnings


def load_connections_toml(
    path: Path | None = None,
    *,
    reject_plaintext_passwords: bool = True,
) -> dict[str, ConnectionProfile]:
    """Parse profiles from `connections.toml` (top-level) or `config.toml` (`[connections.<name>]`)."""
    toml_path = Path(path) if path is not None else default_connections_toml_path()
    if not toml_path.exists():
        raise FileNotFoundError(f"Snowflake connections file not found: {toml_path}")

    with toml_path.open("rb") as fh:
        raw = tomllib.load(fh)

    sections = _extract_profile_sections(toml_path, raw)
    profiles: dict[str, ConnectionProfile] = {}
    for name, section in sections.items():
        if not isinstance(section, dict):
            continue
        if reject_plaintext_passwords:
            for forbidden in _FORBIDDEN_CREDENTIAL_KEYS:
                if section.get(forbidden):
                    raise SnowguardSecurityError(
                        f"Profile [{name}] in {toml_path.name} contains plaintext '{forbidden}'. "
                        "Use authenticator = 'externalbrowser' SSO, private_key_path, or token_file_path instead."
                    )
        account = str(section.get("account") or "").strip()
        user = str(section.get("user") or "").strip()
        if not account or not user:
            raise SnowguardError(f"Profile [{name}] in {toml_path.name} requires 'account' and 'user'.")

        key_raw = section.get("private_key_path") or section.get("private_key_file")
        key_path = Path(str(key_raw)).expanduser() if key_raw else None
        tok_raw = section.get("token_file_path")
        token_path = Path(str(tok_raw)).expanduser() if tok_raw else None
        stmt_timeout = int(section.get("statement_timeout_seconds", 30))
        if stmt_timeout <= 0:
            raise SnowguardSecurityError(f"Profile [{name}] must set statement_timeout_seconds > 0.")
        if bool(section.get("ocsp_fail_open", False)):
            raise SnowguardSecurityError(f"Profile [{name}] cannot set ocsp_fail_open = true.")
        if not bool(section.get("verify_session", True)):
            raise SnowguardSecurityError(f"Profile [{name}] cannot disable verify_session.")
        profiles[name] = ConnectionProfile(
            name=name, account=account, user=user,
            authenticator=str(section.get("authenticator") or "externalbrowser"),
            role=str(section["role"]).strip() if section.get("role") else None,
            warehouse=str(section["warehouse"]).strip() if section.get("warehouse") else None,
            database=str(section["database"]).strip() if section.get("database") else None,
            schema=str(section["schema"]).strip() if section.get("schema") else None,
            private_key_path=key_path, token_file_path=token_path,
            client_store_temporary_credential=bool(section.get("client_store_temporary_credential", True)),
            statement_timeout_seconds=stmt_timeout,
            login_timeout_seconds=int(section.get("login_timeout_seconds", 30)),
            network_timeout_seconds=int(section.get("network_timeout_seconds", 60)),
            query_tag=str(section.get("query_tag") or "snowguard").strip(),
            abort_detached_query=bool(section.get("abort_detached_query", True)),
            ocsp_fail_open=False,
            disable_secondary_roles=bool(section.get("disable_secondary_roles", True)),
            verify_session=True,
            inject_os_truststore=bool(section.get("inject_os_truststore", True)),
        )
    return profiles


def list_profile_summaries(path: Path | None = None) -> dict[str, Any]:
    """Return metadata-only summary of configured Snowflake profiles (zero secret values)."""
    toml_path = Path(path) if path is not None else default_connections_toml_path()
    default_prof = resolve_default_profile_name(toml_path)
    if not toml_path.exists():
        return {
            "config_file": str(toml_path),
            "exists": False,
            "default_profile": default_prof,
            "profiles": [],
        }
    profiles = load_connections_toml(toml_path)
    items: list[dict[str, Any]] = []
    for name, prof in sorted(profiles.items()):
        cred_ready = True
        if prof.private_key_path is not None:
            cred_ready = prof.private_key_path.is_file()
        elif prof.token_file_path is not None:
            cred_ready = prof.token_file_path.is_file()
        prof_warnings: list[str] = []
        if not prof.role:
            prof_warnings.append("role is unset; Snowflake session will use account default role.")
        token_caching = (
            prof.authenticator.lower() == "externalbrowser"
            and prof.client_store_temporary_credential
        )
        items.append(
            {
                "name": name,
                "is_default": name == default_prof,
                "account": prof.account,
                "user": prof.user,
                "authenticator": prof.authenticator,
                "role": prof.role,
                "role_explicit": bool(prof.role),
                "warehouse": prof.warehouse,
                "database": prof.database,
                "schema": prof.schema,
                "credential_file_ready": cred_ready,
                "token_caching_enabled": token_caching,
                "ocsp_fail_open": prof.ocsp_fail_open,
                "warnings": prof_warnings,
            }
        )
    return {
        "config_file": str(toml_path),
        "exists": True,
        "default_profile": default_prof,
        "profiles": items,
    }
