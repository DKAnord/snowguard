"""Local DuckDB (with stdlib sqlite3 fallback) backend for offline Snowflake testing."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import sqlite3
import threading
from collections.abc import Sequence
from datetime import date, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

from snowguard.audit import deduplicate_columns
from snowguard.cve_tls import verify_package_floor
from snowguard.errors import SnowguardError, SnowguardSecurityError
from snowguard.storage import (
    infer_column_types,
    load_snapshot_manifest,
    read_parquet_snapshot,
    unescape_cwe1236_cell,
    write_parquet_snapshot,
)

__all__ = ["OfflineTwinBackend", "infer_column_types", "read_parquet_snapshot", "write_parquet_snapshot"]

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_DECIMAL_TYPE_RE = re.compile(r"^DECIMAL\((\d{1,2}),(\d{1,2})\)$")
_SAFE_SQL_TYPE_RE = re.compile(r"^(?:VARCHAR|TEXT|BIGINT|INTEGER|DOUBLE|BOOLEAN|DATE|DECIMAL\(\d{1,2},\d{1,2}\))$")

sqlite3.register_converter("DECIMAL", lambda b: Decimal(b.decode("utf-8")))
sqlite3.register_converter("BOOLEAN", lambda b: b.strip().lower() not in {b"0", b"false", b""})
sqlite3.register_converter("DATE", lambda b: b.decode("utf-8"))

_SAMPLE_ORDERS: tuple[tuple[Any, ...], ...] = (
    ("ORD-1001", "CUST-01", "US", "WEB", "2026-01-12", 1420.50, 12), ("ORD-1002", "CUST-02", "EU", "API", "2026-02-04", 985.00, 8),
    ("ORD-1003", "CUST-01", "EU", "PARTNER", "2026-02-19", 2134.75, 19), ("ORD-1004", "CUST-03", "APAC", "WEB", "2026-03-08", 642.00, 4),
    ("ORD-1005", "CUST-04", "US", "API", "2026-03-22", 1890.25, 15), ("ORD-1006", "CUST-02", "US", "WEB", "2026-04-11", 1120.00, 9),
    ("ORD-1007", "CUST-03", "EU", "PARTNER", "2026-05-03", 1560.40, 13), ("ORD-1008", "CUST-04", "APAC", "API", "2026-05-27", 2740.00, 21),
    ("ORD-1009", "CUST-01", "US", "WEB", "2026-06-14", 893.10, 7), ("ORD-1010", "CUST-02", "EU", "WEB", "2026-07-09", 1980.00, 16),
    ("ORD-1011", "CUST-03", "APAC", "API", "2026-08-18", 1245.60, 10), ("ORD-1012", "CUST-04", "EU", "PARTNER", "2026-09-25", 1672.90, 14),
)

_SAMPLE_CUSTOMERS: tuple[tuple[Any, ...], ...] = (
    ("CUST-01", "Acme Corp", "US", "alice@example.invalid", "+1-555-010-1001", "GB00TEST00000000000001", "Contact alice@example.invalid or +1-555-010-1001"),
    ("CUST-02", "Globex Inc", "EU", "bob@example.invalid", "+44-20-7946-0102", "DE00000000000000000002", "SSN 123-45-6789 on file"),
    ("CUST-03", "Initech LLC", "APAC", "carol@example.invalid", "+45-32-12-34-56", "FR0000000000000000000000003", "ID 010203-1234 verified"),
    ("CUST-04", "Umbrella Co", "US", "dan@example.invalid", "+1-555-010-1004", "GB00TEST00000000000004", "Standard account"),
)

_SAMPLE_STG_EVENTS: tuple[tuple[Any, ...], ...] = (
    ("EVT-901", "ORD-1001", "CREATED", "2026-01-13 08:00:00"),
    ("EVT-901", "ORD-1001", "CONFIRMED", "2026-01-13 12:30:00"),
    ("EVT-902", "ORD-1002", "CREATED", "2026-02-05 09:15:00"),
    ("EVT-903", "ORD-1003", "PENDING", "2026-02-20 06:00:00"),
    ("EVT-903", "ORD-1003", "SHIPPED", "2026-02-20 14:45:00"),
)


def _safe_ident(name: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9_]", "_", name.strip()).upper()
    return f"TBL_{clean}" if (not clean or clean[0].isdigit()) else clean


def _pyarrow_ready() -> bool:
    try:
        verify_package_floor("pyarrow", required=True)
        return True
    except Exception:
        return False


def _arrow_type_to_sql(atype: Any, pa: Any) -> str:
    if pa.types.is_boolean(atype):
        return "BOOLEAN"
    if pa.types.is_integer(atype):
        return "BIGINT"
    if pa.types.is_floating(atype):
        return "DOUBLE"
    if pa.types.is_decimal(atype):
        return f"DECIMAL({atype.precision},{atype.scale})"
    return "DATE" if pa.types.is_date(atype) else "VARCHAR"


def _prepare_sqlite_cell(val: Any, sql_type: str) -> Any:
    if val is None:
        return None
    if sql_type == "BOOLEAN":
        return (1 if val else 0) if isinstance(val, bool) else (1 if str(val).strip().lower() in {"true", "1", "t", "yes"} else 0)
    if sql_type in {"BIGINT", "INTEGER"}:
        return int(val)
    if sql_type == "DOUBLE":
        return float(val)
    if sql_type.startswith("DECIMAL("):
        d = val if isinstance(val, Decimal) else Decimal(str(val))
        return str(d).encode("utf-8") if len(d.as_tuple().digits) > 15 else float(d)
    if sql_type == "DATE":
        return val.isoformat() if isinstance(val, (date, datetime)) else str(val)
    return json.dumps(val, ensure_ascii=False, allow_nan=False) if isinstance(val, (dict, list)) else str(val)


_SQLITE_ALLOWED_ACTIONS = frozenset({
    action
    for name in ("SQLITE_SELECT", "SQLITE_READ", "SQLITE_FUNCTION", "SQLITE_RECURSIVE")
    if (action := getattr(sqlite3, name, None)) is not None
})


def _sqlite_readonly_authorizer(
    action: int, arg1: str | None, _arg2: str | None, _dbname: str | None, _source: str | None
) -> int:
    if action in _SQLITE_ALLOWED_ACTIONS:
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_PRAGMA and (arg1 or "").lower() == "table_info":
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


class OfflineTwinBackend:
    """In-memory DuckDB or SQLite backend with external access disabled after data load."""

    def __init__(
        self, data_dir: Path | None = None, *, prefer_sqlite: bool = False,
        database_name: str = "TWIN_DB", schema_name: str = "PUBLIC",
    ) -> None:
        self.database_name, self.schema_name = database_name, schema_name
        self.data_dir = Path(data_dir) if data_dir is not None else None
        self.fingerprint, self.engine = ":synthetic:", "sqlite"
        self._locked, self._lock = False, threading.RLock()
        self._sqlite_dec_scales: dict[str, int | None] = {}
        self._conn: Any = None
        if not prefer_sqlite:
            try:
                import duckdb

                verify_package_floor("duckdb")
                self._conn, self.engine = duckdb.connect(":memory:"), "duckdb"
            except ImportError:
                self.engine = "sqlite"
        if self._conn is None:
            self._conn = sqlite3.connect(
                ":memory:", detect_types=sqlite3.PARSE_DECLTYPES, check_same_thread=False
            )
        if data_dir is not None:
            self._mount_directory(Path(data_dir))
        else:
            self.seed_sample_tables()
        self._lockdown()

    def _lockdown(self) -> None:
        if self.engine == "duckdb":
            for stmt in (
                "SET autoinstall_known_extensions = false",
                "SET autoload_known_extensions = false",
                "SET enable_external_access = false",
                "SET lock_configuration = true",
            ):
                self._conn.execute(stmt)
        else:
            self._conn.set_authorizer(_sqlite_readonly_authorizer)
        self._locked = True

    def seed_sample_tables(self) -> None:
        """Create deterministic synthetic sample tables for local development and tests."""
        self._conn.execute(
            "CREATE TABLE ORDERS (ORDER_ID VARCHAR, CUSTOMER_ID VARCHAR, REGION VARCHAR, "
            "CHANNEL VARCHAR, ORDER_DATE VARCHAR, AMOUNT DOUBLE, QUANTITY INTEGER)"
        )
        self._conn.executemany("INSERT INTO ORDERS VALUES (?, ?, ?, ?, ?, ?, ?)", _SAMPLE_ORDERS)
        self._conn.execute(
            "CREATE TABLE CUSTOMERS (CUSTOMER_ID VARCHAR, CUSTOMER_NAME VARCHAR, REGION VARCHAR, "
            "CONTACT_EMAIL VARCHAR, PHONE_NUMBER VARCHAR, ACCOUNT_IBAN VARCHAR, NOTES VARCHAR)"
        )
        self._conn.executemany("INSERT INTO CUSTOMERS VALUES (?, ?, ?, ?, ?, ?, ?)", _SAMPLE_CUSTOMERS)
        self._conn.execute(
            "CREATE TABLE STG_ORDER_EVENTS (EVENT_ID VARCHAR, ORDER_ID VARCHAR, STATUS VARCHAR, UPDATED_AT VARCHAR)"
        )
        self._conn.executemany("INSERT INTO STG_ORDER_EVENTS VALUES (?, ?, ?, ?)", _SAMPLE_STG_EVENTS)

    def mount_directory(self, directory: Path) -> list[str]:
        """Public wrapper refusing post-lockdown external mounts."""
        with self._lock:
            if self._locked:
                raise SnowguardSecurityError("Local twin backend is locked; cannot mount new files.")
            return self._mount_directory(directory)

    def _load_sqlite_table(
        self, tbl_name: str, cols: list[str], sql_types: list[str], rows: list[tuple[Any, ...]]
    ) -> None:
        for col, stype in zip(cols, sql_types, strict=False):
            if m := _DECIMAL_TYPE_RE.fullmatch(stype):
                sc = int(m.group(2))
                prev = self._sqlite_dec_scales.get(col, sc)
                self._sqlite_dec_scales[col] = sc if prev == sc else None
        col_defs = ", ".join(f'"{c}" {t}' for c, t in zip(cols, sql_types, strict=False))
        self._conn.execute(f'CREATE TABLE "{tbl_name}" ({col_defs})')
        if rows:
            ph = ", ".join("?" for _ in cols)
            self._conn.executemany(f'INSERT INTO "{tbl_name}" VALUES ({ph})', rows)

    def _mount_directory(self, directory: Path) -> list[str]:
        """Materialize `.parquet` and `.csv` files in a local folder into in-memory tables."""
        if not directory.is_dir():
            raise FileNotFoundError(f"Local data directory not found: {directory}")
        base = directory.resolve()
        manifest_by_file = load_snapshot_manifest(directory)
        allowed_sufs = {".parquet", ".csv"} if (self.engine == "duckdb" or _pyarrow_ready()) else {".csv"}
        mounted, used_tables = [], set()
        hasher = hashlib.sha256(str(base).encode("utf-8"))
        for path in sorted(directory.iterdir()):
            if path.is_symlink() or not path.is_file():
                continue
            resolved, suf = path.resolve(), path.suffix.lower()
            if not resolved.is_relative_to(base) or suf not in allowed_sufs:
                continue
            st = resolved.stat()
            hasher.update(f"{path.name}|{st.st_size}|{st.st_mtime_ns}\n".encode())
            base_tbl = _safe_ident(path.stem)
            tbl_name, suffix_n = base_tbl, 2
            while tbl_name in used_tables:
                tbl_name = f"{base_tbl}_{suffix_n}"
                suffix_n += 1
            used_tables.add(tbl_name)
            mentry = manifest_by_file.get(path.name)
            if mentry:
                hasher.update(json.dumps(mentry, sort_keys=True).encode("utf-8"))
            raw_mtypes = mentry.get("column_types") if isinstance(mentry, dict) else None
            mtypes = {
                str(k): str(v)
                for k, v in (raw_mtypes.items() if isinstance(raw_mtypes, dict) else ())
                if _SAFE_SQL_TYPE_RE.fullmatch(str(v))
            }
            cwe_unescape = bool(isinstance(mentry, dict) and mentry.get("cwe1236_neutralized"))
            if self.engine == "duckdb":
                escaped = str(resolved).replace("'", "''")
                if suf == ".parquet":
                    verify_package_floor("pyarrow")
                    self._conn.execute(f"CREATE OR REPLACE TABLE {tbl_name} AS SELECT * FROM read_parquet('{escaped}')")
                elif mtypes:
                    tsql = "{" + ", ".join("'{}': '{}'".format(k.replace("'", "''"), v) for k, v in mtypes.items()) + "}"
                    self._conn.execute(
                        f"CREATE OR REPLACE TABLE {tbl_name} AS SELECT * FROM read_csv('{escaped}', header=true, types={tsql})"
                    )
                    if cwe_unescape:
                        for col_k, col_t in mtypes.items():
                            if col_t in {"VARCHAR", "TEXT"}:
                                qc = '"' + col_k.replace('"', '""') + '"'
                                self._conn.execute(
                                    f"UPDATE {tbl_name} SET {qc} = substr({qc}, 2) WHERE {qc} IS NOT NULL "
                                    f"AND left({qc}, 1) = '''' AND regexp_matches(substr({qc}, 2), '^([=+\\-@|\\t\\r\\n]|[ \\t\\r\\n]+[=+\\-@|])')"
                                )
                else:
                    try:
                        self._conn.execute(f"CREATE OR REPLACE TABLE {tbl_name} AS SELECT * FROM read_csv_auto('{escaped}')")
                    except Exception:
                        self._conn.execute(f"CREATE OR REPLACE TABLE {tbl_name} AS SELECT * FROM read_csv_auto('{escaped}', encoding='CP1252')")
                mounted.append(tbl_name)
                continue
            if suf == ".parquet":
                import pyarrow as pa
                import pyarrow.parquet as pq

                atbl = pq.read_table(str(resolved))
                orig_fields = list(atbl.column_names)
                cols = deduplicate_columns([_safe_ident(c) for c in orig_fields])
                if not cols:
                    continue
                stypes = [_arrow_type_to_sql(atbl.schema.field(i).type, pa) for i in range(len(cols))]
                py_rows = [
                    tuple(_prepare_sqlite_cell(r.get(orig), st) for orig, st in zip(orig_fields, stypes, strict=False))
                    for r in atbl.to_pylist()
                ]
                self._load_sqlite_table(tbl_name, cols, stypes, py_rows)
                mounted.append(tbl_name)
                continue
            raw_bytes = resolved.read_bytes()
            try:
                decoded = raw_bytes.decode("utf-8-sig")
            except UnicodeDecodeError:
                decoded = raw_bytes.decode("cp1252", errors="replace")
            reader_csv = csv.reader(io.StringIO(decoded, newline=""))
            orig_fields = next(reader_csv, [])
            clean_fields = [unescape_cwe1236_cell(c) if cwe_unescape else c for c in orig_fields]
            cols = deduplicate_columns([_safe_ident(c) for c in clean_fields])
            if not cols:
                continue
            stypes = [mtypes.get(cf, "TEXT") for cf in clean_fields]
            csv_rows = [
                tuple(
                    None
                    if i >= len(row) or (cell := row[i]) == ""
                    else (unescape_cwe1236_cell(cell) if (cwe_unescape and stype in {"VARCHAR", "TEXT"}) else _prepare_sqlite_cell(cell, stype))
                    for i, stype in enumerate(stypes)
                )
                for row in reader_csv if row
            ]
            self._load_sqlite_table(tbl_name, cols, stypes, csv_rows)
            mounted.append(tbl_name)
        self.fingerprint = hasher.hexdigest()
        return mounted

    def execute(
        self, sql: str, *, params: Sequence[Any] | None = None, max_fetch_rows: int | None = None
    ) -> tuple[list[str], list[dict[str, Any]]]:
        """Execute SQL with optional bound parameters and bounded fetch, returning deduped columns."""
        with self._lock:
            if self._conn is None:
                raise SnowguardError("Local twin backend is closed.")
            cur = self._conn.execute(sql, list(params)) if params else self._conn.execute(sql)
            if cur.description is None:
                return [], []
            columns = deduplicate_columns([str(col[0]) for col in cur.description])
            raw_rows = (
                cur.fetchmany(max_fetch_rows)
                if (max_fetch_rows is not None and max_fetch_rows > 0)
                else cur.fetchall()
            )
            if self.engine == "sqlite" and self._sqlite_dec_scales:
                rows: list[dict[str, Any]] = []
                for raw in raw_rows:
                    item = dict(zip(columns, raw, strict=False))
                    for col, val in item.items():
                        if (
                            isinstance(val, Decimal)
                            and (sc := self._sqlite_dec_scales.get(col.upper())) is not None
                            and max(0, -int(val.as_tuple().exponent)) < sc
                        ):
                            item[col] = val.quantize(Decimal(10) ** -sc)
                    rows.append(item)
                return columns, rows
            return columns, [dict(zip(columns, row, strict=False)) for row in raw_rows]

    def list_objects(
        self, kind: str = "tables", database: str | None = None, schema: str | None = None
    ) -> list[str]:
        """List databases, schemas, tables, views, or semantic views in the offline backend."""
        low_kind = kind.lower().replace("-", "_").rstrip("s")
        if low_kind == "database":
            return [self.database_name, "TEMP"]
        if low_kind == "schema":
            return [self.schema_name, "INFORMATION_SCHEMA"]
        if low_kind == "semantic_view":
            if self.data_dir is None or not self.data_dir.is_dir():
                return []
            suffix, base = ".semantic.json", self.data_dir.resolve()
            return sorted(
                p.name[: -len(suffix)].upper()
                for p in self.data_dir.iterdir()
                if not p.is_symlink() and p.is_file() and p.resolve().is_relative_to(base) and p.name.lower().endswith(suffix)
            )
        if low_kind == "view":
            q = (
                "SELECT table_name AS n FROM information_schema.tables WHERE table_schema = 'main' AND table_type = 'VIEW' ORDER BY table_name"
                if self.engine == "duckdb"
                else "SELECT name AS n FROM sqlite_master WHERE type = 'view' ORDER BY name"
            )
            return [str(r["n"]).upper() for r in self.execute(q)[1]]
        q = (
            "SELECT table_name AS n FROM information_schema.tables WHERE table_schema = 'main' ORDER BY table_name"
            if self.engine == "duckdb"
            else "SELECT name AS n FROM sqlite_master WHERE type IN ('table', 'view') ORDER BY name"
        )
        return [str(r["n"]).upper() for r in self.execute(q)[1]]

    def describe_semantic_view(self, view_name: str) -> list[dict[str, Any]]:
        """Load local `<name>.semantic.json` metadata entries for offline semantic view tests."""
        short = view_name.strip().split(".")[-1].strip('"')
        if not _IDENT_RE.fullmatch(short):
            raise ValueError(f"Invalid semantic view identifier: {view_name!r}")
        if self.data_dir is not None and self.data_dir.is_dir():
            target, base = f"{short.lower()}.semantic.json", self.data_dir.resolve()
            for path in self.data_dir.iterdir():
                if not path.is_symlink() and path.is_file() and path.resolve().is_relative_to(base) and path.name.lower() == target:
                    loaded = json.loads(path.read_text(encoding="utf-8"))
                    if isinstance(loaded, list):
                        return [item for item in loaded if isinstance(item, dict)]
        raise SnowguardError(f"Semantic view {view_name!r} not found in local twin.")

    def describe_table(self, table_name: str) -> list[dict[str, Any]]:
        """Return normalized column metadata for `table_name`."""
        short = table_name.strip().split(".")[-1].strip('"')
        if not _IDENT_RE.fullmatch(short):
            raise ValueError(f"Invalid table identifier: {table_name!r}")
        if self.engine == "duckdb":
            _, rows = self.execute(f'DESCRIBE "{short}"')
            return [{"name": str(r["column_name"]).upper(), "type": str(r["column_type"]), "nullable": r.get("null") == "YES"} for r in rows]
        _, rows = self.execute(f'PRAGMA table_info("{short}")')
        return [{"name": str(r["name"]).upper(), "type": str(r["type"]), "nullable": not bool(r.get("notnull"))} for r in rows]

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None
