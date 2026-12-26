"""Signal 1: Prepared result column metadata & Wire / Arrow / Pandas RAM byte-width estimator."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from typing import Any

from snowguard.redact import is_pii_column, scrub_text_pii

SF_TYPE_CODES: Mapping[int, str] = {
    0: "FIXED", 1: "REAL", 2: "TEXT", 3: "DATE", 4: "TIMESTAMP_NTZ",
    5: "VARIANT", 6: "TIMESTAMP_LTZ", 7: "TIMESTAMP_TZ", 8: "TIMESTAMP_NTZ",
    9: "OBJECT", 10: "ARRAY", 11: "BINARY", 12: "TIME", 13: "BOOLEAN",
    14: "GEOGRAPHY", 15: "GEOMETRY", 16: "VECTOR", 17: "MAP",
}
_SEMI_TYPES = frozenset({"VARIANT", "ARRAY", "OBJECT", "MAP", "JSON", "STRUCT", "GEOGRAPHY", "GEOMETRY", "VECTOR"})
_TYPE_ARGS_RE = re.compile(r"^\s*([A-Za-z0-9_ ]+?)\s*(?:\(\s*(\d+)\s*(?:,\s*(\d+)\s*)?\))?\s*$")
_ALIAS_RE = re.compile(r"\s+AS\s+\"?([A-Za-z_][A-Za-z0-9_$]*)\"?\s*$", re.IGNORECASE)
_CLEAN_COL_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_$]*$")


def normalize_sf_type(
    raw_type: str | int,
    precision: int | None = None,
    scale: int | None = None,
    max_length: int | None = None,
) -> tuple[str, int | None, int | None, int | None]:
    """Normalize Snowflake `type_code`, SQL type string, or DuckDB/SQLite type into canonical spec."""
    if isinstance(raw_type, int):
        return SF_TYPE_CODES.get(raw_type, "TEXT"), precision, scale, max_length
    m = _TYPE_ARGS_RE.match(str(raw_type or "TEXT").strip())
    head = (m.group(1) if m else str(raw_type)).strip().upper().replace(" ", "_")
    arg1 = int(m.group(2)) if (m and m.group(2) is not None) else None
    arg2 = int(m.group(3)) if (m and m.group(3) is not None) else None
    if head in {"NUMBER", "DECIMAL", "NUMERIC", "FIXED", "DEC"}:
        p = precision if precision is not None else (arg1 if arg1 is not None else 38)
        s = scale if scale is not None else (arg2 if arg2 is not None else 0)
        return "FIXED", p, s, None
    if head in {"TINYINT", "BYTEINT", "SMALLINT"}:
        return "FIXED", precision or 4, 0, None
    if head in {"INT", "INTEGER"}:
        return "FIXED", precision or 9, 0, None
    if head == "BIGINT":
        return "FIXED", precision or 18, 0, None
    if head in {"HUGEINT", "INT128"}:
        return "FIXED", precision or 38, 0, None
    if head in {"FLOAT", "FLOAT4", "FLOAT8", "DOUBLE", "DOUBLE_PRECISION", "REAL"}:
        return "REAL", None, None, None
    if head in {"BOOLEAN", "BOOL"}:
        return "BOOLEAN", None, None, None
    if head in {"DATE", "TIME"}:
        return head, None, None, None
    if head in {"TIMESTAMP_TZ", "TIMESTAMPTZ", "TIMESTAMP_WITH_TIME_ZONE"}:
        return "TIMESTAMP_TZ", None, None, None
    if head == "TIMESTAMP_LTZ":
        return "TIMESTAMP_LTZ", None, None, None
    if head in {"TIMESTAMP", "TIMESTAMP_NTZ", "DATETIME", "TIMESTAMP_WITHOUT_TIME_ZONE"}:
        return "TIMESTAMP_NTZ", None, None, None
    if head in {"BINARY", "VARBINARY", "BLOB"}:
        return "BINARY", None, None, max_length if max_length is not None else arg1
    if head in {"VARIANT", "JSON"}:
        return "VARIANT", None, None, None
    if head in {"ARRAY", "LIST"} or head.endswith("[]"):
        return "ARRAY", None, None, None
    if head in {"OBJECT", "STRUCT", "MAP"} or head.startswith(("STRUCT", "MAP")):
        return "OBJECT", None, None, None
    if head in _SEMI_TYPES:
        return head, None, None, None
    return "TEXT", None, None, max_length if max_length is not None else arg1


def estimate_column_bytes(
    sf_type: str,
    precision: int | None = None,
    scale: int | None = None,
    max_length: int | None = None,
) -> tuple[int, int, int]:
    """Return deterministic `(wire_bytes, arrow_bytes, pandas_bytes)` per row."""
    t = sf_type.upper()
    if t == "BOOLEAN":
        return 1, 1, 2
    if t == "DATE":
        return 4, 4, 8
    if t in {"TIME", "REAL"}:
        return 8, 8, 8
    if t == "TIMESTAMP_TZ":
        return 16, 12, 16
    if t in {"TIMESTAMP_NTZ", "TIMESTAMP_LTZ", "TIMESTAMP"}:
        return 12, 8, 8
    if t == "FIXED":
        p = 38 if precision is None else int(precision)
        s = 0 if scale is None else int(scale)
        if s == 0:
            if p <= 4:
                return 2, 2, 8
            if p <= 9:
                return 4, 4, 8
            return (8, 8, 8) if p <= 18 else (16, 16, 32)
        return (10, 16, 24) if p <= 18 else (16, 16, 48)
    if t == "BINARY":
        eff = (
            64
            if (max_length is None or max_length <= 0 or max_length >= 8_388_608)
            else min(512, max(1, int(max_length)))
        )
        return eff, eff + 4, 64 + eff
    if t in _SEMI_TYPES:
        return 256, 320, 640
    if max_length is None or max_length <= 0 or max_length >= 16_777_216:
        eff_txt = 32
    elif max_length <= 32:
        eff_txt = max(1, int(max_length))
    else:
        eff_txt = min(256, 32 + (int(max_length) - 32) // 4)
    return max(4, (eff_txt * 5 + 7) // 8), eff_txt + 4, 64 + eff_txt


@dataclass(frozen=True)
class ColumnLoadSpec:
    """Per-column prepared metadata and Wire/Arrow/Pandas RAM byte-width breakdown."""

    name: str
    sf_type: str
    precision: int | None
    scale: int | None
    max_length: int | None
    nullable: bool
    wire_bytes: int
    arrow_bytes: int
    pandas_bytes: int
    is_pii: bool
    is_semi_structured: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def sanitize_col_label(raw_name: str, index: int, *, redact_pii: bool = True) -> str:
    """Prevent unaliased SQL string literals (`'secret'`) from leaking into column metadata."""
    candidate = str(raw_name or "").strip()
    if not candidate or "'" in candidate or "$$" in candidate or "\x00" in candidate:
        return f"EXPR_{index}"
    cleaned = scrub_text_pii(candidate) if redact_pii else candidate
    return cleaned if len(cleaned) <= 128 else f"EXPR_{index}"


def build_column_spec(
    name: str,
    raw_type: str | int,
    *,
    index: int = 1,
    precision: int | None = None,
    scale: int | None = None,
    max_length: int | None = None,
    nullable: bool = True,
    redact_pii: bool = True,
) -> ColumnLoadSpec:
    """Construct a `ColumnLoadSpec` from Snowflake, DuckDB, SQLite, or catalog metadata."""
    sf_type, p, s, mlen = normalize_sf_type(raw_type, precision, scale, max_length)
    wire, arrow, pandas = estimate_column_bytes(sf_type, p, s, mlen)
    safe_name = sanitize_col_label(name, index, redact_pii=redact_pii)
    return ColumnLoadSpec(
        name=safe_name,
        sf_type=sf_type,
        precision=p,
        scale=s,
        max_length=mlen,
        nullable=bool(nullable),
        wire_bytes=wire,
        arrow_bytes=arrow,
        pandas_bytes=pandas,
        is_pii=is_pii_column(safe_name),
        is_semi_structured=sf_type in _SEMI_TYPES,
    )


def columns_from_snowflake_describe(
    meta_rows: Sequence[Any], *, redact_pii: bool = True
) -> list[ColumnLoadSpec]:
    """Convert `cursor.describe(sql)` (`ResultMetadata` sequence or dicts) into `ColumnLoadSpec`s."""
    cols: list[ColumnLoadSpec] = []
    for idx, item in enumerate(meta_rows, start=1):
        if isinstance(item, Mapping):
            cols.append(
                build_column_spec(
                    str(item.get("name") or f"COL_{idx}"),
                    item.get("type") if item.get("type") is not None else item.get("sf_type", "TEXT"),
                    index=idx,
                    precision=item.get("precision"),
                    scale=item.get("scale"),
                    max_length=(
                        item.get("max_length")
                        if item.get("max_length") is not None
                        else item.get("internal_size")
                    ),
                    nullable=bool(item.get("nullable", True)),
                    redact_pii=redact_pii,
                )
            )
        else:
            cols.append(
                build_column_spec(
                    str(getattr(item, "name", item[0])),
                    int(getattr(item, "type_code", item[1])),
                    index=idx,
                    precision=getattr(item, "precision", item[4] if len(item) > 4 else None),
                    scale=getattr(item, "scale", item[5] if len(item) > 5 else None),
                    max_length=getattr(item, "internal_size", item[3] if len(item) > 3 else None),
                    nullable=bool(getattr(item, "is_nullable", item[6] if len(item) > 6 else True)),
                    redact_pii=redact_pii,
                )
            )
    return cols


def infer_columns_from_plan_and_catalog(
    flat_ops: Sequence[Mapping[str, Any]],
    catalog: Mapping[str, Any] | None = None,
    *,
    redact_pii: bool = True,
) -> list[ColumnLoadSpec]:
    """Fallback column width inference when live/DuckDB `DESCRIBE` metadata is not provided."""
    scanned = {
        str(obj).replace('"', "").strip().upper()
        for op in flat_ops
        if op.get("operation") == "TableScan"
        for obj in (op.get("objects") or [])
    }
    scanned_short = {n.split(".")[-1] for n in scanned}
    col_lookup: dict[str, Mapping[str, Any]] = {}
    scanned_cols: list[Mapping[str, Any]] = []
    if catalog:
        raw_tbls = catalog.get("tables") if isinstance(catalog.get("tables"), Mapping) else catalog
        if isinstance(raw_tbls, Mapping):
            for tname, tmeta in raw_tbls.items():
                if not (isinstance(tmeta, Mapping) and isinstance(tmeta.get("columns"), list)):
                    continue
                tup = str(tname).replace('"', "").strip().upper()
                if not scanned or tup in scanned or tup.split(".")[-1] in scanned_short:
                    for c in tmeta["columns"]:
                        if isinstance(c, Mapping) and c.get("name"):
                            col_lookup.setdefault(str(c["name"]).upper(), c)
                            scanned_cols.append(c)
    res_op = next((op for op in flat_ops if op.get("operation") == "Result"), flat_ops[0] if flat_ops else {})
    exprs = [str(e) for e in (res_op.get("expressions") or [])]
    if not exprs and scanned_cols:
        return columns_from_snowflake_describe(scanned_cols, redact_pii=redact_pii)
    specs: list[ColumnLoadSpec] = []
    for idx, expr in enumerate(exprs, start=1):
        alias_m = _ALIAS_RE.search(expr)
        up = expr.strip().upper()
        base = expr.split(".")[-1].strip().strip('"')
        name = alias_m.group(1) if alias_m else (base if _CLEAN_COL_RE.fullmatch(base) else f"EXPR_{idx}")
        c = col_lookup.get(base.upper())
        if c is not None:
            specs.append(
                build_column_spec(
                    name,
                    c.get("type", "TEXT"),
                    index=idx,
                    precision=c.get("precision"),
                    scale=c.get("scale"),
                    max_length=c.get("max_length"),
                    nullable=bool(c.get("nullable", True)),
                    redact_pii=redact_pii,
                )
            )
        elif up.startswith(("COUNT(", "ROW_NUMBER(", "RANK(", "DENSE_RANK(")):
            specs.append(build_column_spec(name, "FIXED", index=idx, precision=18, scale=0, nullable=False, redact_pii=redact_pii))
        elif up.startswith(("SUM(", "AVG(")):
            specs.append(build_column_spec(name, "FIXED", index=idx, precision=38, scale=4, redact_pii=redact_pii))
        elif "::DATE" in up or up.startswith(("DATE_TRUNC(", "TO_DATE(")):
            specs.append(build_column_spec(name, "DATE", index=idx, redact_pii=redact_pii))
        else:
            specs.append(build_column_spec(name, "TEXT", index=idx, redact_pii=redact_pii))
    return specs


def summarize_schema_load(
    columns: Sequence[ColumnLoadSpec],
    *,
    tainted_indices: set[int] | None = None,
    tainted_aliases: set[str] | None = None,
) -> dict[str, Any]:
    """Aggregate byte widths, duplicate names, semi-structured blobs, and PII/tainted projections."""
    t_idx = tainted_indices or set()
    t_alias = {a.upper() for a in (tainted_aliases or set())}
    enriched: list[ColumnLoadSpec] = []
    seen: set[str] = set()
    dups: list[str] = []
    for pos, col in enumerate(columns):
        key = col.name.upper()
        if key in seen and col.name not in dups:
            dups.append(col.name)
        seen.add(key)
        tainted = col.is_pii or (pos in t_idx) or (key in t_alias)
        enriched.append(
            ColumnLoadSpec(
                name=col.name,
                sf_type=col.sf_type,
                precision=col.precision,
                scale=col.scale,
                max_length=col.max_length,
                nullable=col.nullable,
                wire_bytes=col.wire_bytes,
                arrow_bytes=col.arrow_bytes,
                pandas_bytes=col.pandas_bytes,
                is_pii=tainted,
                is_semi_structured=col.is_semi_structured,
            )
            if tainted != col.is_pii
            else col
        )
    return {
        "column_count": len(enriched),
        "wire_bytes_per_row": sum(c.wire_bytes for c in enriched),
        "arrow_bytes_per_row": sum(c.arrow_bytes for c in enriched),
        "pandas_bytes_per_row": sum(c.pandas_bytes for c in enriched),
        "duplicate_columns": dups,
        "pii_columns": [c.name for c in enriched if c.is_pii],
        "semi_structured_columns": [c.name for c in enriched if c.is_semi_structured],
        "columns": [c.to_dict() for c in enriched],
    }
