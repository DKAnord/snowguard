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

from snowguard.sql_lexer import Token, tokenize_sql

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
    "-----BEGIN " + r"[A-Z ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----)?"
)
_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_JSON_KV_PII_RE = re.compile(
    r'("(?:e?mail|phone|mobile|iban|ssn|cpr|password|passwd|secret|token|api_?key|'
    r'first_?name|last_?name|full_?name|customer_?name|contact_?name|user_?name|salary)"\s*:\s*)"[^"]*"',
    re.IGNORECASE,
)
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_SELECT_STOP_WORDS = frozenset({
    "FROM", "INTO", "WHERE", "GROUP", "HAVING", "QUALIFY", "ORDER", "LIMIT", "FETCH",
    "UNION", "EXCEPT", "INTERSECT",
})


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
        return scrub_text_pii(val)
    if isinstance(val, Mapping):
        return {
            k: (REDACTED_MARKER if (v is not None and is_pii_column(k)) else _redact_nested_value(v))
            for k, v in val.items()
        }
    if isinstance(val, list):
        return [_redact_nested_value(item) for item in val]
    return val


def _read_select_items_at(tokens: Sequence[Token], select_idx: int) -> list[list[Token]]:
    i = select_idx + 1
    n = len(tokens)
    if i < n and tokens[i].upper in {"DISTINCT", "ALL"}:
        i += 1
    items: list[list[Token]] = []
    cur: list[Token] = []
    depth = 0
    while i < n:
        tok = tokens[i]
        if tok.kind == "LPAREN":
            depth += 1
        elif tok.kind == "RPAREN":
            if depth == 0:
                break
            depth -= 1
        elif depth == 0:
            if tok.kind == "IDENT" and tok.upper in _SELECT_STOP_WORDS:
                break
            if tok.kind == "COMMA":
                if cur:
                    items.append(cur)
                    cur = []
                i += 1
                continue
        cur.append(tok)
        i += 1
    if cur:
        items.append(cur)
    return items


def _item_is_wildcard(item: Sequence[Token]) -> bool:
    return any(t.kind == "STAR" for t in item) and len(item) <= 3


def _item_alias(item: Sequence[Token]) -> str | None:
    if len(item) >= 3 and item[-2].upper == "AS" and item[-1].kind in {"IDENT", "QUOTED_IDENT"}:
        return item[-1].text.strip('"').upper()
    if (
        len(item) >= 2
        and item[-1].kind in {"IDENT", "QUOTED_IDENT"}
        and item[-2].kind not in {"DOT", "OP"}
        and item[-1].upper not in {"END", "NULL", "TRUE", "FALSE"}
    ):
        return item[-1].text.strip('"').upper()
    return None


def find_pii_tainted_projections(sql: str) -> tuple[set[int], set[str]]:
    """Identify output positions and aliases tainted by PII across CTEs, subqueries, and set ops."""
    tokens = tokenize_sql(sql)
    if not tokens:
        return set(), set()

    all_select_lists = [
        _read_select_items_at(tokens, idx)
        for idx, tok in enumerate(tokens)
        if tok.kind == "IDENT" and tok.upper == "SELECT"
    ]
    tainted_names: set[str] = set()
    for _ in range(8):
        added = False
        for items in all_select_lists:
            for item in items:
                if _item_is_wildcard(item):
                    continue
                if any(
                    t.kind in {"IDENT", "QUOTED_IDENT"}
                    and (is_pii_column(t.text.strip('"')) or t.text.strip('"').upper() in tainted_names)
                    for t in item
                ):
                    alias = _item_alias(item)
                    if alias and alias not in tainted_names:
                        tainted_names.add(alias)
                        added = True
        if not added:
            break

    # Skip leading WITH CTEs to inspect top-level output branches (including UNION/INTERSECT/EXCEPT).
    i = 0
    n = len(tokens)
    depth = 0
    if tokens[0].upper == "WITH":
        while i < n:
            if tokens[i].kind == "LPAREN":
                depth += 1
            elif tokens[i].kind == "RPAREN":
                depth = max(0, depth - 1)
            elif depth == 0 and tokens[i].upper == "SELECT":
                break
            i += 1

    tainted_indices: set[int] = set()
    tainted_aliases: set[str] = set()
    depth = 0
    for idx in range(i, n):
        tok = tokens[idx]
        if tok.kind == "LPAREN":
            depth += 1
        elif tok.kind == "RPAREN":
            depth = max(0, depth - 1)
        elif depth == 0 and tok.kind == "IDENT" and tok.upper == "SELECT":
            seen_wildcard = False
            for pos, item in enumerate(_read_select_items_at(tokens, idx)):
                if _item_is_wildcard(item):
                    seen_wildcard = True
                    continue
                if any(
                    t.kind in {"IDENT", "QUOTED_IDENT"}
                    and (is_pii_column(t.text.strip('"')) or t.text.strip('"').upper() in tainted_names)
                    for t in item
                ):
                    if not seen_wildcard:
                        tainted_indices.add(pos)
                    alias = _item_alias(item)
                    if alias:
                        tainted_aliases.add(alias)
    return tainted_indices, (tainted_aliases | tainted_names)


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
        if enabled and (is_pii_column(col) or idx in t_idx or col.upper() in t_alias)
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
