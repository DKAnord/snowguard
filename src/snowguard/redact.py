"""PII column/value redaction, strict finite JSON encoding, and CWE-1236 CSV neutralization."""

from __future__ import annotations

import csv
import io
import json
import math
import re
from collections.abc import Mapping, Sequence
from datetime import date, datetime
from decimal import Decimal
from typing import Any

REDACTED_MARKER = "[REDACTED_PII]"

_PII_COL_RE = re.compile(
    r"(?:^|_)(?:e?mail|phone|mobile|tel|iban|bic|swift|ssn|cpr|nin|passport|"
    r"password|passwd|secret|token|api_?key|credit_?card|card_?num(?:ber)?|"
    r"street|address|zip|postal|birth_?date|dob|tax_?id)(?:$|_)",
    re.IGNORECASE,
)
_EMAIL_VALUE_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IBAN_VALUE_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b")
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def is_pii_column(col_name: str) -> bool:
    """Return True if a column name matches common PII or credential naming patterns."""
    return bool(_PII_COL_RE.search(str(col_name or "").strip()))


def _scrub_text_pii(text: str) -> str:
    scrubbed = _EMAIL_VALUE_RE.sub(REDACTED_MARKER, text)
    return _IBAN_VALUE_RE.sub(REDACTED_MARKER, scrubbed)


def sanitize_json_value(value: Any) -> Any:
    """Convert database values into strict RFC-8259 JSON-safe values (`NaN`/`Inf` -> `None`)."""
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, Decimal):
        fval = float(value)
        return fval if math.isfinite(fval) else None
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, bytes):
        return f"<bytes:{len(value)}>"
    if isinstance(value, str):
        return value
    if isinstance(value, Mapping):
        return {str(k): sanitize_json_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [sanitize_json_value(item) for item in value]
    return str(value)


def redact_rows(
    columns: Sequence[str],
    rows: Sequence[Mapping[str, Any]],
    *,
    enabled: bool = True,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Sanitize row dicts and redact PII columns and inline email/IBAN values when enabled."""
    pii_cols = [col for col in columns if enabled and is_pii_column(col)]
    pii_set = set(pii_cols)
    out: list[dict[str, Any]] = []
    for raw in rows:
        clean_row: dict[str, Any] = {}
        for col in columns:
            val = sanitize_json_value(raw.get(col))
            if enabled and col in pii_set and val is not None:
                clean_row[col] = REDACTED_MARKER
            elif enabled and isinstance(val, str):
                clean_row[col] = _scrub_text_pii(val)
            else:
                clean_row[col] = val
        out.append(clean_row)
    return out, pii_cols


def dumps_strict_json(payload: Any, *, indent: int | None = None) -> str:
    """Serialize payload with `allow_nan=False` after recursive NaN/Inf sanitization."""
    return json.dumps(
        sanitize_json_value(payload),
        ensure_ascii=False,
        allow_nan=False,
        indent=indent,
    )


def neutralize_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula-injection prefixes (CWE-1236) on text cells."""
    if value is None:
        return ""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if isinstance(value, float) and not math.isfinite(value):
            return ""
        return str(value)
    text = str(value)
    if text and text[0] in _FORMULA_PREFIXES:
        return "'" + text
    return text


def rows_to_safe_csv(columns: Sequence[str], rows: Sequence[Mapping[str, Any]]) -> str:
    """Render rows as RFC-4180 CSV with CWE-1236 formula neutralization."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow([neutralize_csv_cell(c) for c in columns])
    for row in rows:
        writer.writerow([neutralize_csv_cell(row.get(c)) for c in columns])
    return buf.getvalue()
