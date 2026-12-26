"""QueryResult exporters, expiring 0600 query cache, and redacted local snapshot exports."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import time
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from snowguard.audit import (
    enforce_private_dir,
    enforce_private_file,
    record_audit_event,
    write_private_text,
)
from snowguard.config import GuardPolicy
from snowguard.cve_tls import verify_package_floor
from snowguard.errors import SnowguardError, SnowguardPolicyError, SnowguardSecurityError
from snowguard.ide_hook import SECRET_FILE_RE
from snowguard.redact import dumps_strict_json, rows_to_safe_csv
from snowguard.sql_guard import SqlFinding
from snowguard.twin import write_parquet_snapshot

if TYPE_CHECKING:
    from snowguard.client import GuardedSnowflakeClient

_DOTTED_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_$]*(\.[A-Za-z_][A-Za-z0-9_$]*){0,2}$")
_SAFE_STEM_RE = re.compile(r"[^a-z0-9_]+")
_CACHE_FILE_RE = re.compile(r"^[0-9a-f]{64}\.json$")


@dataclass
class QueryResult:
    """Structured query result carrying policy metadata, static findings, and safe exporters."""

    columns: list[str]
    rows: list[dict[str, Any]]
    row_count: int
    truncated: bool
    redacted_columns: list[str]
    findings: list[SqlFinding]
    backend: str
    executed_sql: str
    elapsed_ms: float
    completeness: str = "complete"
    sql_sha256: str = ""
    query_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        digest = self.sql_sha256 or hashlib.sha256(self.executed_sql.encode("utf-8")).hexdigest()
        return {
            "columns": self.columns,
            "rows": self.rows,
            "row_count": self.row_count,
            "truncated": self.truncated,
            "completeness": self.completeness,
            "redacted_columns": self.redacted_columns,
            "findings": [f.to_dict() for f in self.findings],
            "backend": self.backend,
            "sql_sha256": digest,
            "query_id": self.query_id,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }

    def to_json(self, *, indent: int | None = None) -> str:
        return dumps_strict_json(self.to_dict(), indent=indent)

    def to_safe_csv(self) -> str:
        return rows_to_safe_csv(self.columns, self.rows)

    def to_markdown_table(self) -> str:
        if not self.columns:
            base = "_No columns returned._"
            return (
                base
                if not self.truncated
                else f"{base}\n\n_Incomplete result ({self.completeness}): truncated to {self.row_count} row(s)._"
            )
        header = "| " + " | ".join(self.columns) + " |"
        sep = "| " + " | ".join("---" for _ in self.columns) + " |"
        lines = [header, sep]
        for row in self.rows:
            vals = [
                str("" if row.get(c) is None else row.get(c))
                .replace("\r\n", " ")
                .replace("\n", " ")
                .replace("\r", " ")
                .replace("|", "\\|")
                for c in self.columns
            ]
            lines.append("| " + " | ".join(vals) + " |")
        if self.truncated:
            if self.completeness == "truncated_bytes":
                lines.append(
                    f"\n_Incomplete result ({self.completeness}): truncated to {self.row_count} row(s) by snowguard byte limit._"
                )
            else:
                lines.append(
                    f"\n_Incomplete result ({self.completeness}): truncated to {self.row_count} row(s) by snowguard policy._"
                )
        elif self.completeness == "user_limited":
            lines.append(f"\n_Result bounded by query LIMIT ({self.row_count} row(s))._")
        return "\n".join(lines)

    def to_arrow(self) -> Any:
        verify_package_floor("pyarrow", required=True)
        import pyarrow as pa

        if not self.rows:
            return pa.table({col: pa.array([], type=pa.null()) for col in self.columns})
        return pa.Table.from_pylist(self.rows)


class QueryCache:
    """File-backed JSON TTL cache avoiding repeat Snowflake queries and SSO popups."""

    def __init__(self, cache_dir: Path) -> None:
        self.cache_dir = Path(cache_dir)

    def _entry_path(self, key_parts: Sequence[Any]) -> Path:
        raw = dumps_strict_json(list(key_parts))
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        return self.cache_dir / f"{digest}.json"

    def purge_expired(self, ttl_seconds: int) -> int:
        """Delete expired/corrupt snowguard cache files only (never touching unrelated JSON files)."""
        if ttl_seconds <= 0 or not self.cache_dir.exists():
            return 0
        if any(p.is_symlink() for p in (self.cache_dir, *self.cache_dir.parents)):
            raise SnowguardSecurityError(f"Refusing to access symlink cache directory: {self.cache_dir}")
        if not self.cache_dir.is_dir():
            return 0
        removed = 0
        now = time.time()
        for entry in list(self.cache_dir.glob("*.json")):
            if not _CACHE_FILE_RE.fullmatch(entry.name) or entry.is_symlink():
                continue
            should_remove = False
            try:
                payload = json.loads(entry.read_text(encoding="utf-8"))
                if not isinstance(payload, dict) or not payload.get("snowguard_cache"):
                    continue
                if now - float(payload.get("saved_at", 0.0)) > ttl_seconds:
                    should_remove = True
            except (OSError, ValueError, TypeError):
                should_remove = True
            if should_remove:
                entry.unlink(missing_ok=True)
                removed += 1
        return removed

    def get(self, key_parts: Sequence[Any], ttl_seconds: int) -> dict[str, Any] | None:
        if ttl_seconds <= 0:
            return None
        self.purge_expired(ttl_seconds)
        path = self._entry_path(key_parts)
        if not path.is_file() or path.is_symlink():
            return None
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            path.unlink(missing_ok=True)
            return None
        if not isinstance(payload, dict):
            path.unlink(missing_ok=True)
            return None
        saved_at = float(payload.get("saved_at", 0.0))
        if time.time() - saved_at > ttl_seconds:
            path.unlink(missing_ok=True)
            return None
        result = payload.get("result")
        return result if isinstance(result, dict) else None

    def put(self, key_parts: Sequence[Any], result_dict: dict[str, Any]) -> None:
        enforce_private_dir(self.cache_dir)
        path = self._entry_path(key_parts)
        if path.is_symlink():
            raise SnowguardSecurityError(f"Refusing to overwrite symlink cache file: {path}")
        tmp_path = path.with_suffix(f".{os.getpid()}.{secrets.token_hex(6)}.tmp")
        body = dumps_strict_json(
            {"snowguard_cache": True, "saved_at": time.time(), "result": result_dict}
        ).encode("utf-8")
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(tmp_path), flags, 0o600)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(body)
            os.replace(tmp_path, path)
            enforce_private_file(path)
        finally:
            tmp_path.unlink(missing_ok=True)


def _pyarrow_available() -> bool:
    try:
        import pyarrow  # noqa: F401

        return True
    except ImportError:
        return False


def export_twin_snapshot(
    client: GuardedSnowflakeClient,
    target_or_sql: str,
    out_dir: Path,
    *,
    name: str | None = None,
    fmt: str = "auto",
    max_rows: int = 5_000,
) -> dict[str, Any]:
    """Export a bounded, PII-redacted dataset without overriding client policy restrictions."""
    if max_rows <= 0:
        raise SnowguardPolicyError("snapshot max_rows must be >= 1.")
    if not client.policy.redact_pii:
        raise SnowguardSecurityError("Refusing disk snapshot export with PII redaction disabled.")
    raw_target = target_or_sql.strip()
    if _DOTTED_IDENT_RE.fullmatch(raw_target):
        stem_src = name or raw_target.split(".")[-1]
        sql = f"SELECT * FROM {raw_target}"
    else:
        stem_src = name or "query_snapshot"
        sql = raw_target

    dataset_name = _SAFE_STEM_RE.sub("_", stem_src.strip().lower()).strip("_") or "snapshot"
    if fmt == "parquet" and not _pyarrow_available():
        raise SnowguardError("PyArrow is required for --format parquet. Install snowguard[twin].")
    chosen_fmt = "parquet" if (fmt in {"auto", "parquet"} and _pyarrow_available()) else "csv"

    eff_rows = min(max_rows, client.policy.max_rows) if client.policy.max_rows > 0 else max_rows
    prev = client.policy
    snap_policy = GuardPolicy(
        read_only=True,
        allow_write=False,
        max_rows=eff_rows,
        max_result_bytes=prev.max_result_bytes,
        redact_pii=True,
        block_select_star=prev.block_select_star,
        exclude_databases=prev.exclude_databases,
        exclude_schemas=prev.exclude_schemas,
        exclude_tables=prev.exclude_tables,
        audit_log_path=prev.audit_log_path,
    )
    res = client.query(sql, _policy_override=snap_policy, _bypass_cache=True)

    target_dir = enforce_private_dir(Path(out_dir))
    file_name = f"{dataset_name}.{chosen_fmt}"
    out_file = target_dir / file_name
    manifest_path = target_dir / "manifest.json"
    if out_file.is_symlink() or manifest_path.is_symlink():
        raise SnowguardSecurityError("Refusing to write snapshot through symlink.")
    if SECRET_FILE_RE.search(str(out_file)):
        raise SnowguardSecurityError(f"Refusing to write snapshot to protected path: {out_file}")
    if chosen_fmt == "parquet":
        write_parquet_snapshot(res.rows, out_file, columns=res.columns)
        enforce_private_file(out_file)
    else:
        write_private_text(out_file, res.to_safe_csv(), encoding="utf-8")

    manifest: dict[str, Any] = {"datasets": {}}
    if manifest_path.is_file():
        try:
            loaded = json.loads(manifest_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                manifest = loaded
                manifest.setdefault("datasets", {})
        except ValueError:
            manifest = {"datasets": {}}

    entry = {
        "file": file_name,
        "format": chosen_fmt,
        "row_count": res.row_count,
        "columns": res.columns,
        "redacted_columns": res.redacted_columns,
        "truncated": res.truncated,
        "completeness": res.completeness,
        "updated_at_utc": datetime.now(UTC).isoformat(),
    }
    manifest["datasets"][dataset_name] = entry
    write_private_text(manifest_path, dumps_strict_json(manifest, indent=2) + "\n", encoding="utf-8")
    record_audit_event(
        prev.audit_log_path,
        event="snapshot",
        status="ok",
        backend=client.backend_name,
        identity=client._identity_label(),
        sql_sha256=res.sql_sha256,
        query_id=res.query_id,
        row_count=res.row_count,
        truncated=res.truncated,
        completeness=res.completeness,
        redacted_columns=res.redacted_columns,
    )
    return {"dataset": dataset_name, "path": str(out_file), "manifest": str(manifest_path), **entry}
