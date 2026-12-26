"""$0 offline DuckDB (with stdlib sqlite3 fallback) Snowflake Twin backend."""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path
from typing import Any

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

_SYNTH_ORDERS: tuple[tuple[Any, ...], ...] = (
    ("ORD-1001", "CUST-01", "EU_NORTH", "SUEZ", "2026-01-12", 14200.50, 120),
    ("ORD-1002", "CUST-02", "EU_NORTH", "CAPE", "2026-02-04", 9850.00, 84),
    ("ORD-1003", "CUST-01", "EU_CENTRAL", "CAPE", "2026-02-19", 21340.75, 190),
    ("ORD-1004", "CUST-03", "EU_CENTRAL", "DIRECT", "2026-03-08", 6420.00, 45),
    ("ORD-1005", "CUST-04", "NA", "DIRECT", "2026-03-22", 18900.25, 150),
    ("ORD-1006", "CUST-02", "EU_NORTH", "SUEZ", "2026-04-11", 11200.00, 96),
    ("ORD-1007", "CUST-03", "EU_CENTRAL", "CAPE", "2026-05-03", 15600.40, 132),
    ("ORD-1008", "CUST-04", "NA", "DIRECT", "2026-05-27", 27400.00, 210),
    ("ORD-1009", "CUST-01", "EU_NORTH", "CAPE", "2026-06-14", 8930.10, 72),
    ("ORD-1010", "CUST-02", "EU_CENTRAL", "SUEZ", "2026-07-09", 19800.00, 165),
    ("ORD-1011", "CUST-03", "NA", "DIRECT", "2026-08-18", 12450.60, 104),
    ("ORD-1012", "CUST-04", "EU_NORTH", "CAPE", "2026-09-25", 16720.90, 140),
)

_SYNTH_CUSTOMERS: tuple[tuple[Any, ...], ...] = (
    ("CUST-01", "Nordic Demo Retail", "EU_NORTH", "buyer1@example.invalid", "DK0000000000000001", "Note: contact buyer1@example.invalid"),
    ("CUST-02", "Baltic Demo Supply", "EU_NORTH", "buyer2@example.invalid", "DE00000000000000000002", "Standard terms"),
    ("CUST-03", "Alpine Demo Group", "EU_CENTRAL", "ops3@example.invalid", "SE0000000000000000000003", "Priority lane"),
    ("CUST-04", "Atlantic Demo Co", "NA", "ap4@example.invalid", "GB00TEST00000000000004", "Direct berth"),
)

_SYNTH_STG_SHIPMENTS: tuple[tuple[Any, ...], ...] = (
    ("SHP-901", "ORD-1001", "CAPE", "2026-01-13 08:00:00", 120),
    ("SHP-901", "ORD-1001", "CAPE", "2026-01-13 12:30:00", 120),
    ("SHP-902", "ORD-1002", "CAPE", "2026-02-05 09:15:00", 84),
    ("SHP-903", "ORD-1003", "SUEZ", "2026-02-20 06:00:00", 190),
    ("SHP-903", "ORD-1003", "CAPE", "2026-02-20 14:45:00", 190),
)


def _safe_ident(name: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9_]", "_", name.strip()).upper()
    if not clean or clean[0].isdigit():
        clean = f"TBL_{clean}"
    return clean


class OfflineTwinBackend:
    """Zero-credit local analytics engine emulating Snowflake schemas in DuckDB or SQLite."""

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
        self.engine = "sqlite"
        self._conn: Any = None
        if not prefer_sqlite:
            try:
                import duckdb

                self._conn = duckdb.connect(":memory:")
                self.engine = "duckdb"
            except ImportError:
                self.engine = "sqlite"
        if self._conn is None:
            self._conn = sqlite3.connect(":memory:")

        if data_dir is not None:
            self.mount_directory(Path(data_dir))
        else:
            self.seed_synthetic_enterprise()

    def seed_synthetic_enterprise(self) -> None:
        """Populate deterministic synthetic enterprise tables (0 real data / PII)."""
        self._conn.execute(
            "CREATE TABLE FACT_ORDERS ("
            "ORDER_ID VARCHAR, CUSTOMER_ID VARCHAR, REGION VARCHAR, ROUTE_REGIME VARCHAR, "
            "ORDER_DATE VARCHAR, REVENUE_EUR DOUBLE, UNITS INTEGER)"
        )
        self._conn.executemany(
            "INSERT INTO FACT_ORDERS VALUES (?, ?, ?, ?, ?, ?, ?)",
            _SYNTH_ORDERS,
        )
        self._conn.execute(
            "CREATE TABLE DIM_CUSTOMERS ("
            "CUSTOMER_ID VARCHAR, CUSTOMER_NAME VARCHAR, REGION VARCHAR, "
            "CONTACT_EMAIL VARCHAR, ACCOUNT_IBAN VARCHAR, NOTES VARCHAR)"
        )
        self._conn.executemany(
            "INSERT INTO DIM_CUSTOMERS VALUES (?, ?, ?, ?, ?, ?)",
            _SYNTH_CUSTOMERS,
        )
        self._conn.execute(
            "CREATE TABLE STG_SHIPMENTS ("
            "SHIPMENT_ID VARCHAR, ORDER_ID VARCHAR, ROUTE_REGIME VARCHAR, "
            "UPDATED_AT VARCHAR, UNITS INTEGER)"
        )
        self._conn.executemany(
            "INSERT INTO STG_SHIPMENTS VALUES (?, ?, ?, ?, ?)",
            _SYNTH_STG_SHIPMENTS,
        )

    def mount_directory(self, directory: Path) -> list[str]:
        """Mount `.parquet` and `.csv` files in a local folder as queryable views."""
        if not directory.is_dir():
            raise FileNotFoundError(f"Twin data directory not found: {directory}")
        mounted: list[str] = []
        if self.engine == "duckdb":
            for path in sorted(directory.iterdir()):
                if not path.is_file():
                    continue
                suf = path.suffix.lower()
                if suf not in {".parquet", ".csv"}:
                    continue
                view_name = _safe_ident(path.stem)
                escaped = str(path.resolve()).replace("'", "''")
                reader = "read_parquet" if suf == ".parquet" else "read_csv_auto"
                self._conn.execute(f"CREATE OR REPLACE VIEW {view_name} AS SELECT * FROM {reader}('{escaped}')")
                mounted.append(view_name)
            return mounted

        import csv

        for path in sorted(directory.iterdir()):
            if path.is_file() and path.suffix.lower() == ".csv":
                tbl = _safe_ident(path.stem)
                with path.open("r", encoding="utf-8-sig", newline="") as fh:
                    reader = csv.DictReader(fh)
                    cols = [_safe_ident(c) for c in (reader.fieldnames or [])]
                    if not cols:
                        continue
                    col_defs = ", ".join(f'"{c}" TEXT' for c in cols)
                    self._conn.execute(f'CREATE TABLE "{tbl}" ({col_defs})')
                    placeholders = ", ".join("?" for _ in cols)
                    rows = [tuple(row.get(orig) for orig in (reader.fieldnames or [])) for row in reader]
                    if rows:
                        self._conn.executemany(f'INSERT INTO "{tbl}" VALUES ({placeholders})', rows)
                    mounted.append(tbl)
        return mounted

    def execute(self, sql: str) -> tuple[list[str], list[dict[str, Any]]]:
        """Execute a policy-checked SQL query and return `(columns, dict_rows)`."""
        cur = self._conn.execute(sql)
        if cur.description is None:
            return [], []
        columns = [str(col[0]) for col in cur.description]
        raw_rows = cur.fetchall()
        rows = [dict(zip(columns, row, strict=False)) for row in raw_rows]
        return columns, rows

    def list_objects(
        self,
        kind: str = "tables",
        database: str | None = None,
        schema: str | None = None,
    ) -> list[str]:
        """List databases, schemas, or tables inside the offline twin."""
        low_kind = kind.lower().rstrip("s")
        if low_kind == "database":
            return [self.database_name, "TEMP"]
        if low_kind == "schema":
            return [self.schema_name, "INFORMATION_SCHEMA"]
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

    def describe_table(self, table_name: str) -> list[dict[str, Any]]:
        """Return normalized column metadata for `table_name`."""
        short = table_name.strip().split(".")[-1].strip('"')
        if not _IDENT_RE.fullmatch(short):
            raise ValueError(f"Invalid table identifier: {table_name!r}")
        if self.engine == "duckdb":
            _, rows = self.execute(f'DESCRIBE "{short}"')
            return [
                {"name": str(r["column_name"]).upper(), "type": str(r["column_type"]), "nullable": r.get("null") == "YES"}
                for r in rows
            ]
        _, rows = self.execute(f'PRAGMA table_info("{short}")')
        return [
            {"name": str(r["name"]).upper(), "type": str(r["type"]), "nullable": not bool(r.get("notnull"))}
            for r in rows
        ]

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None


def write_parquet_snapshot(rows: list[dict[str, Any]], path: Path) -> None:
    """Write dict rows to a Parquet file via PyArrow (optional `[twin]` extra)."""
    import pyarrow as pa
    import pyarrow.parquet as pq

    path.parent.mkdir(parents=True, exist_ok=True)
    table = pa.Table.from_pylist(rows)
    pq.write_table(table, str(path))


def read_parquet_snapshot(path: Path) -> list[dict[str, Any]]:
    """Read a Parquet file into dict rows via PyArrow (optional `[twin]` extra)."""
    import pyarrow.parquet as pq

    return pq.read_table(str(path)).to_pylist()
