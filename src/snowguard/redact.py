"""PII column/alias redaction, strict JSON serialization, and CSV formula neutralization."""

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

from snowguard.taint import find_pii_tainted_projections as _find_tainted_impl

REDACTED_MARKER = "[REDACTED_PII]"

_PII_COL_RE = re.compile(
    r"(?:^|_)(?:e?mail|phone|mobile|tel|iban|bic|swift|ssn|cpr|nin|passport|"
    r"password|passwd|secret|token|api_?key|credit_?card|card_?num(?:ber)?|"
    r"street|address|zip|postal|birth_?date|dob|tax_?id|"
    r"first_?name|last_?name|full_?name|given_?name|surname|person_?name|"
    r"customer_?name|contact_?name|user_?name|employee_?name|member_?name|"
    r"patient_?name|holder_?name|display_?name|recipient_?name|"
    r"ip_?addr(?:ess)?|mac_?addr(?:ess)?|national_?id|driver_?licen[cs]e|"
    r"bank_?account|routing_?num(?:ber)?|salary|compensation)(?:$|_)",
    re.IGNORECASE,
)
_EMAIL_VALUE_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IBAN_VALUE_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b")
_SSN_VALUE_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_NATID_VALUE_RE = re.compile(r"\b\d{6}-\d{4}\b")
_PHONE_VALUE_RE = re.compile(
    r"(?<!\w)\+\d{1,3}[\s.-]?\(?\d{2,4}\)?[\s.-]?\d{3,4}[\s.-]?\d{3,4}\b"
)
_LOCAL_PHONE_RE = re.compile(r"(?<!\w)(?:\(\d{3}\)\s*|\b\d{3}[\s.-])\d{3}[\s.-]\d{4}\b")
_CARD_CAND_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
_URL_CREDS_RE = re.compile(r"(https?://)[^/\s:@]+:[^/\s@]+@")
_API_TOKEN_RE = re.compile(
    r"\b(?:ver:\d+-hint:[^\s\"']+|gh[pousr]_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b"
)
_JWT_VALUE_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
)
_BEARER_VALUE_RE = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]{12,}=*", re.IGNORECASE)
_PEM_KEY_RE = re.compile(
    "-----BEGIN " + r"[A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)"
)
_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_JSON_KV_PII_RE = re.compile(
    r'("(?:e?mail|phone|mobile|iban|ssn|cpr|password|passwd|secret|token|api_?key|'
    r'first_?name|last_?name|full_?name|customer_?name|contact_?name|user_?name|'
    r'employee_?name|patient_?name|member_?name|holder_?name|display_?name|'
    r'street_?address|address|dob|birth_?date|passport|salary|compensation|'
    r'contact_?phone|primary_?address)"\s*:\s*)(?:"(?:\\.|[^"\\])*"|-?\d+(?:\.\d+)?)',
    re.IGNORECASE,
)
_FORMULA_PREFIXES = ("=", "+", "-", "@", "|", "\t", "\r", "\n")


def _passes_luhn(digits: list[int]) -> bool:
    if not (13 <= len(digits) <= 19):
        return False
    total = 0
    for idx, d in enumerate(reversed(digits)):
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _scrub_card_match(match: re.Match[str]) -> str:
    raw = match.group(0)
    digits = [int(ch) for ch in raw if ch.isdigit()]
    return REDACTED_MARKER if _passes_luhn(digits) else raw


def is_pii_column(col_name: str) -> bool:
    """Return True if a column name matches PII or credential patterns (handles camelCase)."""
    raw = str(col_name or "").strip()
    norm = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", raw)
    norm = re.sub(r"[^A-Za-z0-9]+", "_", norm)
    return bool(_PII_COL_RE.search(norm))


def scrub_text_pii(text: str) -> str:
    """Scrub secrets, credentials, tokens, payment cards, and PII patterns from text."""
    scrubbed = _PEM_KEY_RE.sub(REDACTED_MARKER, text)
    scrubbed = _URL_CREDS_RE.sub(rf"\1{REDACTED_MARKER}@", scrubbed)
    scrubbed = _JWT_VALUE_RE.sub(REDACTED_MARKER, scrubbed)
    scrubbed = _BEARER_VALUE_RE.sub(f"Bearer {REDACTED_MARKER}", scrubbed)
    scrubbed = _API_TOKEN_RE.sub(REDACTED_MARKER, scrubbed)
    scrubbed = _AWS_KEY_RE.sub(REDACTED_MARKER, scrubbed)
    scrubbed = _JSON_KV_PII_RE.sub(rf'\1"{REDACTED_MARKER}"', scrubbed)
    scrubbed = _EMAIL_VALUE_RE.sub(REDACTED_MARKER, scrubbed)
    scrubbed = _IBAN_VALUE_RE.sub(REDACTED_MARKER, scrubbed)
    scrubbed = _CARD_CAND_RE.sub(_scrub_card_match, scrubbed)
    scrubbed = _SSN_VALUE_RE.sub(REDACTED_MARKER, scrubbed)
    scrubbed = _NATID_VALUE_RE.sub(REDACTED_MARKER, scrubbed)
    scrubbed = _PHONE_VALUE_RE.sub(REDACTED_MARKER, scrubbed)
    return _LOCAL_PHONE_RE.sub(REDACTED_MARKER, scrubbed)


def _redact_nested_value(val: Any) -> Any:
    if isinstance(val, str):
        stripped = val.strip()
        if (stripped.startswith("{") and stripped.endswith("}")) or (
            stripped.startswith("[") and stripped.endswith("]")
        ):
            try:
                parsed = json.loads(stripped)
            except ValueError:
                parsed = None
            if isinstance(parsed, (Mapping, list)):
                return dumps_strict_json(_redact_nested_value(parsed))
        return scrub_text_pii(val)
    if isinstance(val, Mapping):
        return {
            k: (REDACTED_MARKER if (v is not None and is_pii_column(k)) else _redact_nested_value(v))
            for k, v in val.items()
        }
    if isinstance(val, list):
        return [_redact_nested_value(item) for item in val]
    return val


def find_pii_tainted_projections(sql: str) -> tuple[set[int], set[str]]:
    """Identify output positions and aliases tainted by PII across CTEs, subqueries, and set ops."""
    return _find_tainted_impl(sql, is_pii_column)


def sanitize_row_value(value: Any) -> Any:
    """Sanitize values for in-memory rows, Arrow, Parquet & CSV while keeping exact `Decimal`."""
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, Decimal):
        return value if value.is_finite() else None
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, (bytes, bytearray, memoryview)):
        return f"<bytes:{len(value)}>"
    if isinstance(value, Mapping):
        return {str(k): sanitize_row_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [sanitize_row_value(item) for item in value]
    return str(value)


def sanitize_json_value(value: Any) -> Any:
    """Convert database values into strict RFC-8259 JSON-safe values (`Decimal` -> exact string)."""
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, Decimal):
        return str(value) if value.is_finite() else None
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, (bytes, bytearray, memoryview)):
        return f"<bytes:{len(value)}>"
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
    tainted_indices: set[int] | None = None,
    tainted_aliases: set[str] | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Sanitize row dicts and redact PII columns, tainted aliases, and inline PII values."""
    t_idx = tainted_indices or set()
    t_alias = {a.upper() for a in (tainted_aliases or set())}
    pii_cols = [
        col
        for idx, col in enumerate(columns)
        if enabled
        and (
            is_pii_column(col)
            or idx in t_idx
            or col.upper() in t_alias
            or re.sub(r"\s+", "", col).upper() in t_alias
        )
    ]
    pii_set = set(pii_cols)
    out: list[dict[str, Any]] = []
    for raw in rows:
        clean_row: dict[str, Any] = {}
        for col in columns:
            val = sanitize_row_value(raw.get(col))
            if enabled and col in pii_set and val is not None:
                clean_row[col] = REDACTED_MARKER
            elif enabled:
                clean_row[col] = _redact_nested_value(val)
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
    if isinstance(value, Decimal):
        return str(value) if value.is_finite() else ""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if isinstance(value, float) and not math.isfinite(value):
            return ""
        return str(value)
    text = str(value)
    if text and (text[0] in _FORMULA_PREFIXES or text.lstrip(" \t\r\n").startswith(("=", "+", "-", "@", "|"))):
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
