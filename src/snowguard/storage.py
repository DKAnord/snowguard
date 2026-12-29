"""QueryResult exporters, expiring 0600 query cache, and redacted local snapshot exports."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from decimal import Decimal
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

if TYPE_CHECKING:
    from snowguard.client import GuardedSnowflakeClient

_DOTTED_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_$]*(\.[A-Za-z_][A-Za-z0-9_$]*){0,2}$")
_SAFE_STEM_RE = re.compile(r"[^a-z0-9_]+")
_CACHE_FILE_RE = re.compile(r"^[0-9a-f]{64}\.json$")
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_DECIMAL_TYPE_RE = re.compile(r"^DECIMAL\((\d{1,2}),(\d{1,2})\)$")
_CWE1236_PREFIXES = ("=", "+", "-", "@", "|", "\t", "\r", "\n")


def unescape_cwe1236_cell(val: str) -> str:
    """Strip leading single-quote added by CWE-1236 CSV neutralization when loading manifest CSVs."""
    if len(val) >= 2 and val[0] == "'":
        rest = val[1:]
        if rest[0] in _CWE1236_PREFIXES or rest.lstrip(" \t\r\n").startswith(("=", "+", "-", "@", "|")):
            return rest
    return val


def load_snapshot_manifest(directory: Path) -> dict[str, dict[str, Any]]:
    """Index `manifest.json` dataset entries by filename if present and inside `directory`."""
    base, mpath = directory.resolve(), directory / "manifest.json"
    if not mpath.is_file() or mpath.is_symlink() or not mpath.resolve().is_relative_to(base):
        return {}
    try:
        loaded = json.loads(mpath.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    datasets = loaded.get("datasets") if isinstance(loaded, dict) else None
    if not isinstance(datasets, dict):
        return {}
    return {
        entry["file"]: entry
        for entry in datasets.values()
        if isinstance(entry, dict) and isinstance(entry.get("file"), str)
    }


def _is_iso_date(val: str) -> bool:
    if not _ISO_DATE_RE.fullmatch(val):
        return False
    try:
        date.fromisoformat(val)
        return True
    except ValueError:
        return False


def infer_column_types(columns: Sequence[str], rows: Sequence[Mapping[str, Any]]) -> dict[str, str]:
    """Infer portable SQL column types from sanitized Python row values."""
    out: dict[str, str] = {}
    for col in columns:
        vals = [r.get(col) for r in rows if r.get(col) is not None]
        if not vals:
            out[col] = "VARCHAR"
        elif all(isinstance(v, bool) for v in vals):
            out[col] = "BOOLEAN"
        elif all(isinstance(v, int) and not isinstance(v, bool) for v in vals):
            out[col] = "BIGINT"
        elif all(isinstance(v, (Decimal, int)) and not isinstance(v, bool) for v in vals) and any(
            isinstance(v, Decimal) for v in vals
        ):
            decs = [v if isinstance(v, Decimal) else Decimal(v) for v in vals]
            scale = max(max(0, -int(d.as_tuple().exponent)) for d in decs)
            int_d = max(max(1, len(d.as_tuple().digits) - max(0, -int(d.as_tuple().exponent))) for d in decs)
            out[col] = f"DECIMAL({min(38, max(18, int_d + scale))},{scale})"
        elif all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in vals):
            out[col] = "DOUBLE"
        elif all(isinstance(v, str) and _is_iso_date(v) for v in vals):
            out[col] = "DATE"
        else:
            out[col] = "VARCHAR"
    return out


def write_parquet_snapshot(
    rows: list[dict[str, Any]],
    path: Path,
    *,
    columns: Sequence[str] | None = None,
    column_types: Mapping[str, str] | None = None,
) -> None:
    """Write dict rows (or empty typed schema) to a mode-0600 Parquet file via PyArrow."""
    verify_package_floor("pyarrow", required=True)
    import pyarrow as pa
    import pyarrow.parquet as pq

    path.parent.mkdir(parents=True, exist_ok=True)
    cols = [str(c) for c in columns] if columns is not None else ([str(k) for k in rows[0]] if rows else [])
    ctypes = dict(column_types) if column_types is not None else infer_column_types(cols, rows)
    arrays: list[Any] = []
    for col in cols:
        vals = [r.get(col) for r in rows]
        ctype = ctypes.get(col, "VARCHAR")
        if any(isinstance(v, (dict, list)) for v in vals if v is not None):
            arrays.append(pa.array(vals))
        elif ctype == "BOOLEAN":
            arrays.append(pa.array(vals, type=pa.bool_()))
        elif ctype == "BIGINT":
            arrays.append(pa.array(vals, type=pa.int64()))
        elif ctype == "DOUBLE":
            arrays.append(pa.array([float(v) if v is not None else None for v in vals], type=pa.float64()))
        elif m := _DECIMAL_TYPE_RE.fullmatch(ctype):
            prec, scale = int(m.group(1)), int(m.group(2))
            quant = Decimal(10) ** -scale
            norm = [(v if isinstance(v, Decimal) else Decimal(str(v))).quantize(quant) if v is not None else None for v in vals]
            arrays.append(pa.array(norm, type=pa.decimal128(prec, scale)))
        elif ctype == "DATE":
            norm_d = [(v if isinstance(v, date) and not isinstance(v, datetime) else date.fromisoformat(str(v)[:10])) if v is not None else None for v in vals]
            arrays.append(pa.array(norm_d, type=pa.date32()))
        else:
            arrays.append(pa.array([str(v) if v is not None else None for v in vals], type=pa.string()))
    table = pa.table(arrays, names=cols) if cols else pa.table({})
    flags = os.O_CREAT | os.O_WRONLY | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags, 0o600)
    with os.fdopen(fd, "wb") as fh:
        pq.write_table(table, fh)


def read_parquet_snapshot(path: Path) -> list[dict[str, Any]]:
    """Read a Parquet file into dict rows via PyArrow (optional `[twin]` extra)."""
    verify_package_floor("pyarrow", required=True)
    import pyarrow.parquet as pq

    return pq.read_table(str(path)).to_pylist()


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
            return base if not self.truncated else f"{base}\n\n_Incomplete result ({self.completeness}): truncated to {self.row_count} row(s)._"
        lines = ["| " + " | ".join(self.columns) + " |", "| " + " | ".join("---" for _ in self.columns) + " |"]
        for row in self.rows:
            vals = [
                str("" if row.get(c) is None else row.get(c)).replace("\r\n", " ").replace("\n", " ").replace("\r", " ").replace("|", "\\|")
                for c in self.columns
            ]
            lines.append("| " + " | ".join(vals) + " |")
        if self.truncated:
            reason = "byte limit" if self.completeness == "truncated_bytes" else "policy"
            lines.append(f"\n_Incomplete result ({self.completeness}): truncated to {self.row_count} row(s) by snowguard {reason}._")
        elif self.completeness == "user_limited":
            lines.append(f"\n_Result bounded by query LIMIT ({self.row_count} row(s))._")
        return "\n".join(lines)

    def to_arrow(self) -> Any:
        verify_package_floor("pyarrow", required=True)
        import pyarrow as pa

        if not self.rows:
            return pa.table({col: pa.array([], type=pa.null()) for col in self.columns})
        try:
            return pa.Table.from_pylist(self.rows)
        except pa.ArrowInvalid:
            rows = [{k: str(v) if isinstance(v, Decimal) else v for k, v in r.items()} for r in self.rows]
            return pa.Table.from_pylist(rows)


class QueryCache:
    """File-backed JSON TTL cache avoiding repeat Snowflake queries and SSO popups."""

    def __init__(self, cache_dir: Path) -> None:
        self.cache_dir = Path(cache_dir)

    def _entry_path(self, key_parts: Sequence[Any]) -> Path:
        digest = hashlib.sha256(dumps_strict_json(list(key_parts)).encode("utf-8")).hexdigest()
        return self.cache_dir / f"{digest}.json"

    def purge_expired(self, ttl_seconds: int) -> int:
        """Delete expired/corrupt snowguard cache files only (never touching unrelated JSON files)."""
        if ttl_seconds <= 0 or not self.cache_dir.exists():
            return 0
        if any(p.is_symlink() for p in (self.cache_dir, *self.cache_dir.parents)):
            raise SnowguardSecurityError(f"Refusing to access symlink cache directory: {self.cache_dir}")
        if not self.cache_dir.is_dir():
            return 0
        removed, now = 0, time.time()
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
        if not isinstance(payload, dict) or time.time() - float(payload.get("saved_at", 0.0)) > ttl_seconds:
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
        body = dumps_strict_json({"snowguard_cache": True, "saved_at": time.time(), "result": result_dict}).encode("utf-8")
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
        stem_src, sql = name or raw_target.split(".")[-1], f"SELECT * FROM {raw_target}"
    else:
        stem_src, sql = name or "query_snapshot", raw_target

    dataset_name = _SAFE_STEM_RE.sub("_", stem_src.strip().lower()).strip("_") or "snapshot"
    if fmt == "parquet" and not _pyarrow_available():
        raise SnowguardError("PyArrow is required for --format parquet. Install snowguard[twin].")
    chosen_fmt = "parquet" if (fmt in {"auto", "parquet"} and _pyarrow_available()) else "csv"

    eff_rows = min(max_rows, client.policy.max_rows) if client.policy.max_rows > 0 else max_rows
    prev = client.policy
    snap_policy = GuardPolicy(
        read_only=True, allow_write=False, max_rows=eff_rows, max_result_bytes=prev.max_result_bytes,
        redact_pii=True, block_select_star=prev.block_select_star, exclude_databases=prev.exclude_databases,
        exclude_schemas=prev.exclude_schemas, exclude_tables=prev.exclude_tables, audit_log_path=prev.audit_log_path,
    )
    res = client.query(sql, _policy_override=snap_policy, _bypass_cache=True)

    target_dir = enforce_private_dir(Path(out_dir))
    file_name = f"{dataset_name}.{chosen_fmt}"
    out_file, manifest_path = target_dir / file_name, target_dir / "manifest.json"
    if out_file.is_symlink() or manifest_path.is_symlink():
        raise SnowguardSecurityError("Refusing to write snapshot through symlink.")
    if SECRET_FILE_RE.search(str(out_file)):
        raise SnowguardSecurityError(f"Refusing to write snapshot to protected path: {out_file}")
    manifest: dict[str, Any] = {"datasets": {}}
    if manifest_path.exists():
        try:
            loaded = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (ValueError, OSError) as exc:
            raise SnowguardError("Cannot read existing snapshot manifest.") from exc
        if not isinstance(loaded, dict) or not isinstance(loaded.get("datasets", {}), dict):
            raise SnowguardError("Invalid snapshot manifest structure.")
        manifest = loaded
        manifest.setdefault("datasets", {})

    col_types = infer_column_types(res.columns, res.rows)
    if chosen_fmt == "parquet":
        write_parquet_snapshot(res.rows, out_file, columns=res.columns, column_types=col_types)
        enforce_private_file(out_file)
    else:
        write_private_text(out_file, res.to_safe_csv(), encoding="utf-8")

    entry = {
        "file": file_name, "format": chosen_fmt, "row_count": res.row_count,
        "columns": res.columns, "column_types": col_types, "cwe1236_neutralized": chosen_fmt == "csv",
        "redacted_columns": res.redacted_columns, "truncated": res.truncated,
        "completeness": res.completeness, "updated_at_utc": datetime.now(UTC).isoformat(),
    }
    manifest["datasets"][dataset_name] = entry
    write_private_text(manifest_path, dumps_strict_json(manifest, indent=2) + "\n", encoding="utf-8")
    record_audit_event(
        prev.audit_log_path, event="snapshot", status="ok", backend=client.backend_name,
        identity=client._identity_label(), sql_sha256=res.sql_sha256, query_id=res.query_id,
        row_count=res.row_count, truncated=res.truncated, completeness=res.completeness,
        redacted_columns=res.redacted_columns,
    )
    return {"dataset": dataset_name, "path": str(out_file), "manifest": str(manifest_path), **entry}
