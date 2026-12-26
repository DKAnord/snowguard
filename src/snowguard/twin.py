"""Local DuckDB (with stdlib sqlite3 fallback) backend for offline Snowflake testing."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
import sqlite3
import threading
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from snowguard.audit import deduplicate_columns
from snowguard.cve_tls import verify_package_floor
from snowguard.errors import SnowguardError, SnowguardSecurityError

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

_SAMPLE_ORDERS: tuple[tuple[Any, ...], ...] = (
    ("ORD-1001", "CUST-01", "US", "WEB", "2026-01-12", 1420.50, 12),
    ("ORD-1002", "CUST-02", "EU", "API", "2026-02-04", 985.00, 8),
    ("ORD-1003", "CUST-01", "EU", "PARTNER", "2026-02-19", 2134.75, 19),
    ("ORD-1004", "CUST-03", "APAC", "WEB", "2026-03-08", 642.00, 4),
    ("ORD-1005", "CUST-04", "US", "API", "2026-03-22", 1890.25, 15),
    ("ORD-1006", "CUST-02", "US", "WEB", "2026-04-11", 1120.00, 9),
    ("ORD-1007", "CUST-03", "EU", "PARTNER", "2026-05-03", 1560.40, 13),
    ("ORD-1008", "CUST-04", "APAC", "API", "2026-05-27", 2740.00, 21),
    ("ORD-1009", "CUST-01", "US", "WEB", "2026-06-14", 893.10, 7),
    ("ORD-1010", "CUST-02", "EU", "WEB", "2026-07-09", 1980.00, 16),
    ("ORD-1011", "CUST-03", "APAC", "API", "2026-08-18", 1245.60, 10),
    ("ORD-1012", "CUST-04", "EU", "PARTNER", "2026-09-25", 1672.90, 14),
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
    if not clean or clean[0].isdigit():
        clean = f"TBL_{clean}"
    return clean


_SQLITE_ALLOWED_ACTIONS = frozenset({
    action
    for name in ("SQLITE_SELECT", "SQLITE_READ", "SQLITE_FUNCTION", "SQLITE_RECURSIVE")
    if (action := getattr(sqlite3, name, None)) is not None
})


def _sqlite_readonly_authorizer(
    action: int,
    arg1: str | None,
    _arg2: str | None,
    _dbname: str | None,
    _source: str | None,
) -> int:
    if action in _SQLITE_ALLOWED_ACTIONS:
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_PRAGMA and (arg1 or "").lower() == "table_info":
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


class OfflineTwinBackend:
    """In-memory DuckDB or SQLite backend with external access disabled after data load."""

    def __init__(
        self,
        data_dir: Path | None = None,
        *,
        prefer_sqlite: bool = False,
        database_name: str = "TWIN_DB",
        schema_name: str = "PUBLIC",
    ) -> None:
        self.database_name = database_name
        self.schema_name = schema_name
        self.data_dir = Path(data_dir) if data_dir is not None else None
        self.fingerprint = ":synthetic:"
        self.engine = "sqlite"
        self._locked = False
        self._lock = threading.RLock()
        self._conn: Any = None
        if not prefer_sqlite:
            try:
                import duckdb

                verify_package_floor("duckdb")
                self._conn = duckdb.connect(":memory:")
                self.engine = "duckdb"
            except ImportError:
                self.engine = "sqlite"
        if self._conn is None:
            self._conn = sqlite3.connect(":memory:", check_same_thread=False)

        if data_dir is not None:
            self._mount_directory(Path(data_dir))
        else:
            self.seed_sample_tables()
        self._lockdown()

    def _lockdown(self) -> None:
        if self.engine == "duckdb":
            self._conn.execute("SET autoinstall_known_extensions = false")
            self._conn.execute("SET autoload_known_extensions = false")
            self._conn.execute("SET enable_external_access = false")
            self._conn.execute("SET lock_configuration = true")
        else:
            self._conn.set_authorizer(_sqlite_readonly_authorizer)
        self._locked = True

    def seed_sample_tables(self) -> None:
        """Create deterministic synthetic sample tables for local development and tests."""
        self._conn.execute(
            "CREATE TABLE ORDERS ("
            "ORDER_ID VARCHAR, CUSTOMER_ID VARCHAR, REGION VARCHAR, CHANNEL VARCHAR, "
            "ORDER_DATE VARCHAR, AMOUNT DOUBLE, QUANTITY INTEGER)"
        )
        self._conn.executemany(
            "INSERT INTO ORDERS VALUES (?, ?, ?, ?, ?, ?, ?)",
            _SAMPLE_ORDERS,
        )
        self._conn.execute(
            "CREATE TABLE CUSTOMERS ("
            "CUSTOMER_ID VARCHAR, CUSTOMER_NAME VARCHAR, REGION VARCHAR, "
            "CONTACT_EMAIL VARCHAR, PHONE_NUMBER VARCHAR, ACCOUNT_IBAN VARCHAR, NOTES VARCHAR)"
        )
        self._conn.executemany(
            "INSERT INTO CUSTOMERS VALUES (?, ?, ?, ?, ?, ?, ?)",
            _SAMPLE_CUSTOMERS,
        )
        self._conn.execute(
            "CREATE TABLE STG_ORDER_EVENTS ("
            "EVENT_ID VARCHAR, ORDER_ID VARCHAR, STATUS VARCHAR, UPDATED_AT VARCHAR)"
        )
        self._conn.executemany(
            "INSERT INTO STG_ORDER_EVENTS VALUES (?, ?, ?, ?)",
            _SAMPLE_STG_EVENTS,
        )

    def mount_directory(self, directory: Path) -> list[str]:
        """Public wrapper refusing post-lockdown external mounts."""
        with self._lock:
            if self._locked:
                raise SnowguardSecurityError("Local twin backend is locked; cannot mount new files.")
            return self._mount_directory(directory)

    def _mount_directory(self, directory: Path) -> list[str]:
        """Materialize `.parquet` and `.csv` files in a local folder into in-memory tables."""
        if not directory.is_dir():
            raise FileNotFoundError(f"Local data directory not found: {directory}")
        base = directory.resolve()
        mounted: list[str] = []
        used_tables: set[str] = set()
        hasher = hashlib.sha256(str(base).encode("utf-8"))
        for path in sorted(directory.iterdir()):
            if path.is_symlink() or not path.is_file():
                continue
            resolved = path.resolve()
            if not resolved.is_relative_to(base):
                continue
            suf = path.suffix.lower()
            allowed_sufs = {".parquet", ".csv"} if self.engine == "duckdb" else {".csv"}
            if suf not in allowed_sufs:
                continue
            st = resolved.stat()
            hasher.update(f"{path.name}|{st.st_size}|{st.st_mtime_ns}\n".encode())
            base_tbl = _safe_ident(path.stem)
            tbl_name = base_tbl
            suffix_n = 2
            while tbl_name in used_tables:
                tbl_name = f"{base_tbl}_{suffix_n}"
                suffix_n += 1
            used_tables.add(tbl_name)
            if self.engine == "duckdb":
                if suf == ".parquet":
                    verify_package_floor("pyarrow")
                escaped = str(resolved).replace("'", "''")
                if suf == ".parquet":
                    self._conn.execute(f"CREATE OR REPLACE TABLE {tbl_name} AS SELECT * FROM read_parquet('{escaped}')")
                else:
                    try:
                        self._conn.execute(f"CREATE OR REPLACE TABLE {tbl_name} AS SELECT * FROM read_csv_auto('{escaped}')")
                    except Exception:
                        self._conn.execute(f"CREATE OR REPLACE TABLE {tbl_name} AS SELECT * FROM read_csv_auto('{escaped}', encoding='CP1252')")
                mounted.append(tbl_name)
                continue
            raw_bytes = resolved.read_bytes()
            try:
                decoded = raw_bytes.decode("utf-8-sig")
            except UnicodeDecodeError:
                decoded = raw_bytes.decode("cp1252", errors="replace")
            reader_csv = csv.DictReader(io.StringIO(decoded, newline=""))
            orig_fields = list(reader_csv.fieldnames or [])
            cols = deduplicate_columns([_safe_ident(c) for c in orig_fields])
            if not cols:
                continue
            col_defs = ", ".join(f'"{c}" TEXT' for c in cols)
            self._conn.execute(f'CREATE TABLE "{tbl_name}" ({col_defs})')
            placeholders = ", ".join("?" for _ in cols)
            rows = [tuple(row.get(orig) for orig in orig_fields) for row in reader_csv]
            if rows:
                self._conn.executemany(f'INSERT INTO "{tbl_name}" VALUES ({placeholders})', rows)
            mounted.append(tbl_name)
        self.fingerprint = hasher.hexdigest()
        return mounted

    def execute(
        self,
        sql: str,
        *,
        params: Sequence[Any] | None = None,
        max_fetch_rows: int | None = None,
    ) -> tuple[list[str], list[dict[str, Any]]]:
        """Execute SQL with optional bound parameters and bounded fetch, returning deduped columns."""
        with self._lock:
            if self._conn is None:
                raise SnowguardError("Local twin backend is closed.")
            if params is not None and len(params) > 0:
                cur = self._conn.execute(sql, list(params))
            else:
                cur = self._conn.execute(sql)
            if cur.description is None:
                return [], []
            columns = deduplicate_columns([str(col[0]) for col in cur.description])
            raw_rows = (
                cur.fetchmany(max_fetch_rows)
                if (max_fetch_rows is not None and max_fetch_rows > 0)
                else cur.fetchall()
            )
            rows = [dict(zip(columns, row, strict=False)) for row in raw_rows]
            return columns, rows

    def list_objects(
        self,
        kind: str = "tables",
        database: str | None = None,
        schema: str | None = None,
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
            suffix = ".semantic.json"
            base = self.data_dir.resolve()
            return sorted(
                p.name[: -len(suffix)].upper()
                for p in self.data_dir.iterdir()
                if not p.is_symlink() and p.is_file() and p.resolve().is_relative_to(base) and p.name.lower().endswith(suffix)
            )
        if low_kind == "view":
            if self.engine == "duckdb":
                _, rows = self.execute(
                    "SELECT table_name FROM information_schema.tables "
                    "WHERE table_schema = 'main' AND table_type = 'VIEW' ORDER BY table_name"
                )
                return [str(r["table_name"]).upper() for r in rows]
            _, rows = self.execute("SELECT name FROM sqlite_master WHERE type = 'view' ORDER BY name")
            return [str(r["name"]).upper() for r in rows]
        if self.engine == "duckdb":
            _, rows = self.execute(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema = 'main' ORDER BY table_name"
            )
            return [str(r["table_name"]).upper() for r in rows]
        _, rows = self.execute(
            "SELECT name FROM sqlite_master WHERE type IN ('table', 'view') ORDER BY name"
        )
        return [str(r["name"]).upper() for r in rows]

    def describe_semantic_view(self, view_name: str) -> list[dict[str, Any]]:
        """Load local `<name>.semantic.json` metadata entries for offline semantic view tests."""
        short = view_name.strip().split(".")[-1].strip('"')
        if not _IDENT_RE.fullmatch(short):
            raise ValueError(f"Invalid semantic view identifier: {view_name!r}")
        if self.data_dir is not None and self.data_dir.is_dir():
            target = f"{short.lower()}.semantic.json"
            base = self.data_dir.resolve()
            for path in self.data_dir.iterdir():
                if (
                    not path.is_symlink()
                    and path.is_file()
                    and path.resolve().is_relative_to(base)
                    and path.name.lower() == target
                ):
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
            return [
                {
                    "name": str(r["column_name"]).upper(),
                    "type": str(r["column_type"]),
                    "nullable": r.get("null") == "YES",
                }
                for r in rows
            ]
        _, rows = self.execute(f'PRAGMA table_info("{short}")')
        return [
            {
                "name": str(r["name"]).upper(),
                "type": str(r["type"]),
                "nullable": not bool(r.get("notnull")),
            }
            for r in rows
        ]

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None


def write_parquet_snapshot(
    rows: list[dict[str, Any]],
    path: Path,
    *,
    columns: Sequence[str] | None = None,
) -> None:
    """Write dict rows (or empty typed schema) to a mode-0600 Parquet file via PyArrow."""
    verify_package_floor("pyarrow", required=True)
    import pyarrow as pa
    import pyarrow.parquet as pq

    path.parent.mkdir(parents=True, exist_ok=True)
    if rows:
        table = pa.Table.from_pylist(rows)
    else:
        table = pa.table({str(col): pa.array([], type=pa.string()) for col in (columns or [])})
    flags = os.O_CREAT | os.O_WRONLY | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags, 0o600)
    with os.fdopen(fd, "wb") as fh:
        pq.write_table(table, fh)


def read_parquet_snapshot(path: Path) -> list[dict[str, Any]]:
    """Read a Parquet file into dict rows via PyArrow (optional `[twin]` extra)."""
    verify_package_floor("pyarrow", required=True)
    import pyarrow.parquet as pq

    return pq.read_table(str(path)).to_pylist()
