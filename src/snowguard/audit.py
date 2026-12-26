"""Private file helpers, fail-closed audit logging, column dedup & completeness truncation."""

from __future__ import annotations

import os
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from snowguard.errors import SnowguardSecurityError
from snowguard.ide_hook import SECRET_FILE_RE
from snowguard.redact import dumps_strict_json


def strip_sql_semicolons(sql: str) -> str:
    """Strip BOM, outer whitespace, and trailing semicolons without losing comment safety."""
    return sql.lstrip("\ufeff").rstrip().rstrip(";").rstrip()


def _ends_in_line_comment(sql: str) -> bool:
    i, n = 0, len(sql)
    while i < n:
        ch = sql[i]
        if (ch == "-" and i + 1 < n and sql[i + 1] == "-") or (ch == "/" and i + 1 < n and sql[i + 1] == "/"):
            nl = sql.find("\n", i + 2)
            if nl == -1:
                return True
            i = nl + 1
            continue
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            end = sql.find("*/", i + 2)
            i = n if end == -1 else end + 2
            continue
        if ch == "$" and i + 1 < n and sql[i + 1] == "$":
            end = sql.find("$$", i + 2)
            i = n if end == -1 else end + 2
            continue
        if ch in {"'", '"'}:
            q = ch
            i += 1
            while i < n:
                if q == "'" and sql[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if sql[i] == q:
                    if i + 1 < n and sql[i + 1] == q:
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        i += 1
    return False


def append_sql_limit(sql: str, max_rows: int) -> str:
    """Append `LIMIT <max_rows>` safely even if `sql` ends inside a `--` or `//` line comment."""
    return f"{sql}\nLIMIT {max_rows}" if _ends_in_line_comment(sql) else f"{sql} LIMIT {max_rows}"


def read_safe_sql_input(raw: str, stdin_stream: Any) -> tuple[str, str]:
    """Read inline SQL, stdin (`-`), `@file`, or `.sql` path, blocking secrets and symlinks."""
    if raw == "-":
        return stdin_stream.read(), "<stdin>"
    explicit_file = raw.startswith("@")
    cand_str = raw[1:] if explicit_file else raw
    if explicit_file and SECRET_FILE_RE.search(cand_str):
        raise SnowguardSecurityError(f"Refusing to read protected secret file: {cand_str}")
    candidate = Path(cand_str)
    if (explicit_file or candidate.suffix.lower() == ".sql") and candidate.is_file():
        if any(p.is_symlink() for p in (candidate, *candidate.parents)):
            raise SnowguardSecurityError(f"Refusing to read SQL through symlink: {candidate}")
        resolved = str(candidate.resolve())
        if SECRET_FILE_RE.search(cand_str) or SECRET_FILE_RE.search(resolved):
            raise SnowguardSecurityError(f"Refusing to read protected secret file: {candidate}")
        raw_bytes = candidate.read_bytes()
        try:
            return raw_bytes.decode("utf-8-sig"), str(candidate)
        except UnicodeDecodeError:
            return raw_bytes.decode("cp1252", errors="replace"), str(candidate)
    if explicit_file:
        raise FileNotFoundError(f"SQL file not found: {cand_str}")
    return raw, "<inline>"


def enforce_private_dir(path: Path) -> Path:
    """Create directory if needed, refusing symlink ancestors and setting 0700 only on new/.snowguard dirs."""
    target = Path(path)
    if any(p.is_symlink() for p in (target, *target.parents)):
        raise SnowguardSecurityError(f"Refusing to use symlink directory: {target}")
    existed = target.exists()
    target.mkdir(parents=True, exist_ok=True)
    if os.name != "nt" and (not existed or ".snowguard" in target.parts):
        target.chmod(0o700)
    return target


def enforce_private_file(path: Path) -> None:
    """Restrict an existing output file to owner-only permissions (0600) on POSIX."""
    if os.name != "nt" and path.exists():
        path.chmod(0o600)


def write_private_text(path: Path, content: str, *, encoding: str = "utf-8") -> None:
    """Write text to a non-symlink, non-secret path with owner-only mode 0600 on POSIX."""
    dest = Path(path)
    if any(p.is_symlink() for p in (dest, *dest.parents)):
        raise SnowguardSecurityError(f"Refusing to write output through symlink: {dest}")
    if SECRET_FILE_RE.search(str(dest)):
        raise SnowguardSecurityError(f"Refusing to write output to protected path: {dest}")
    enforce_private_dir(dest.parent)
    data = content.encode(encoding)
    flags = os.O_CREAT | os.O_WRONLY | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(dest), flags, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    enforce_private_file(dest)


def append_audit_log(audit_path: Path | None, record: dict[str, Any]) -> None:
    """Append a metadata-only JSON line to `audit_path` or `SNOWGUARD_AUDIT_LOG` (fail-closed)."""
    env_path = os.environ.get("SNOWGUARD_AUDIT_LOG")
    target = Path(audit_path) if audit_path is not None else (Path(env_path) if env_path else None)
    if target is None:
        return
    try:
        if any(p.is_symlink() for p in (target, *target.parents)):
            raise SnowguardSecurityError(f"Refusing audit log symlink path: {target}")
        enforce_private_dir(target.parent)
        line = (dumps_strict_json(record) + "\n").encode("utf-8")
        flags = os.O_CREAT | os.O_WRONLY | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(target), flags, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(line)
        enforce_private_file(target)
    except OSError as exc:
        raise SnowguardSecurityError(f"Audit log write failed for {target}: {exc}") from exc


def record_audit_event(
    audit_path: Path | None,
    *,
    event: str,
    status: str,
    backend: str,
    identity: str,
    sql_sha256: str | None = None,
    query_id: str | None = None,
    row_count: int = 0,
    truncated: bool = False,
    completeness: str = "complete",
    redacted_columns: Sequence[str] = (),
    elapsed_ms: float = 0.0,
    error_type: str | None = None,
) -> None:
    """Emit a standardized metadata-only audit event without storing raw SQL or row values."""
    payload: dict[str, Any] = {
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "event": event,
        "status": status,
        "backend": backend,
        "identity": identity,
        "row_count": row_count,
        "truncated": truncated,
        "completeness": completeness,
        "redacted_columns": list(redacted_columns),
        "elapsed_ms": round(elapsed_ms, 2),
    }
    if sql_sha256 is not None:
        payload["sql_sha256"] = sql_sha256
    if query_id is not None:
        payload["query_id"] = query_id
    if error_type is not None:
        payload["error_type"] = error_type
    append_audit_log(audit_path, payload)


def deduplicate_columns(columns: Sequence[str]) -> list[str]:
    """Disambiguate empty or repeated column labels case-insensitively (`total`, `TOTAL_2`, ...)."""
    raw_list = [str(c) for c in columns]
    reserved_u = {name.upper() for name in raw_list if name}
    used_u: set[str] = set()
    result: list[str] = []
    for idx, name in enumerate(raw_list, start=1):
        base = name if name else f"COL_{idx}"
        base_u = base.upper()
        if base_u not in used_u:
            result.append(base)
            used_u.add(base_u)
            continue
        suffix = 2
        while True:
            cand = f"{base}_{suffix}"
            cand_u = cand.upper()
            if cand_u not in used_u and cand_u not in reserved_u:
                result.append(cand)
                used_u.add(cand_u)
                break
            suffix += 1
    return result


def truncate_rows_with_completeness(
    rows: list[dict[str, Any]],
    *,
    max_rows: int,
    max_result_bytes: int,
    user_limited: bool = False,
) -> tuple[list[dict[str, Any]], bool, str]:
    """Apply row and strict byte budgets (including row 0) and report completeness reason."""
    truncated = False
    reason = "user_limited" if user_limited else "complete"
    limited = rows
    if max_rows > 0 and len(limited) > max_rows:
        limited = limited[:max_rows]
        truncated = True
        reason = "truncated_rows"
    if max_result_bytes > 0 and limited:
        kept: list[dict[str, Any]] = []
        used = 0
        for row in limited:
            size = len(dumps_strict_json(row).encode("utf-8"))
            if used + size > max_result_bytes:
                truncated = True
                reason = "truncated_bytes"
                break
            kept.append(row)
            used += size
        limited = kept
    return limited, truncated, reason
