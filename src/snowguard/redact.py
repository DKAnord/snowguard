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

from snowguard.sql_lexer import Token, read_paren_span, tokenize_sql

REDACTED_MARKER = "[REDACTED_PII]"

_PII_COL_RE = re.compile(
    r"(?:^|_)(?:e?mail|phone|mobile|tel|iban|bic|swift|ssn|cpr|nin|passport|"
    r"password|passwd|secret|token|api_?key|credit_?card|card_?num(?:ber)?|"
    r"street|address|zip|postal|birth_?date|dob|tax_?id)(?:$|_)",
    re.IGNORECASE,
)
_EMAIL_VALUE_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IBAN_VALUE_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b")
_SSN_VALUE_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_NATID_VALUE_RE = re.compile(r"\b\d{6}-\d{4}\b")
_PHONE_VALUE_RE = re.compile(
    r"(?<!\w)\+\d{1,3}[\s.-]?\(?\d{2,4}\)?[\s.-]?\d{3,4}[\s.-]?\d{3,4}\b"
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
    r'("(?:e?mail|phone|mobile|iban|ssn|cpr|password|passwd|secret|token|api_?key)"\s*:\s*)"[^"]*"',
    re.IGNORECASE,
)
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def is_pii_column(col_name: str) -> bool:
    """Return True if a column name matches common PII or credential naming patterns."""
    return bool(_PII_COL_RE.search(str(col_name or "").strip()))


def _scrub_text_pii(text: str) -> str:
    scrubbed = _PEM_KEY_RE.sub(REDACTED_MARKER, text)
    scrubbed = _JWT_VALUE_RE.sub(REDACTED_MARKER, scrubbed)
    scrubbed = _BEARER_VALUE_RE.sub(f"Bearer {REDACTED_MARKER}", scrubbed)
    scrubbed = _AWS_KEY_RE.sub(REDACTED_MARKER, scrubbed)
    scrubbed = _JSON_KV_PII_RE.sub(rf'\1"{REDACTED_MARKER}"', scrubbed)
    scrubbed = _EMAIL_VALUE_RE.sub(REDACTED_MARKER, scrubbed)
    scrubbed = _IBAN_VALUE_RE.sub(REDACTED_MARKER, scrubbed)
    scrubbed = _SSN_VALUE_RE.sub(REDACTED_MARKER, scrubbed)
    scrubbed = _NATID_VALUE_RE.sub(REDACTED_MARKER, scrubbed)
    return _PHONE_VALUE_RE.sub(REDACTED_MARKER, scrubbed)


def _redact_nested_value(val: Any) -> Any:
    if isinstance(val, str):
        return _scrub_text_pii(val)
    if isinstance(val, Mapping):
        return {
            k: (REDACTED_MARKER if (v is not None and is_pii_column(k)) else _redact_nested_value(v))
            for k, v in val.items()
        }
    if isinstance(val, list):
        return [_redact_nested_value(item) for item in val]
    return val


def _split_select_items(tokens: Sequence[Token]) -> list[list[Token]]:
    """Split tokens after SELECT (up to top-level FROM/INTO/set-op) on top-level commas."""
    i = 0
    n = len(tokens)
    depth = 0
    if i < n and tokens[i].upper == "WITH":
        while i < n:
            if tokens[i].kind == "LPAREN":
                depth += 1
            elif tokens[i].kind == "RPAREN":
                depth = max(0, depth - 1)
            elif depth == 0 and tokens[i].upper == "SELECT":
                break
            i += 1
    if i >= n or tokens[i].upper != "SELECT":
        return []
    i += 1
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
            depth = max(0, depth - 1)
        elif depth == 0:
            if tok.kind == "IDENT" and tok.upper in {"FROM", "INTO", "UNION", "EXCEPT", "INTERSECT"}:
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
    if len(item) >= 2 and item[-1].kind in {"IDENT", "QUOTED_IDENT"}:
        return item[-1].text.strip('"').upper()
    return None


def find_pii_tainted_projections(sql: str) -> tuple[set[int], set[str]]:
    """Identify SELECT output positions and aliases derived from PII columns (incl. CTEs/casts)."""
    tokens = tokenize_sql(sql)
    if not tokens:
        return set(), set()

    tainted_names: set[str] = set()
    if tokens[0].upper == "WITH":
        i = 1
        n = len(tokens)
        while i < n:
            if tokens[i].upper == "RECURSIVE":
                i += 1
                continue
            if tokens[i].kind not in {"IDENT", "QUOTED_IDENT"}:
                break
            i += 1
            if i < n and tokens[i].kind == "LPAREN":
                _, i = read_paren_span(tokens, i)
            if i >= n or tokens[i].upper != "AS":
                break
            i += 1
            if i >= n or tokens[i].kind != "LPAREN":
                break
            inner, i = read_paren_span(tokens, i)
            for item in _split_select_items(inner):
                if _item_is_wildcard(item):
                    continue
                if any(
                    t.kind in {"IDENT", "QUOTED_IDENT"}
                    and (
                        is_pii_column(t.text.strip('"'))
                        or t.text.strip('"').upper() in tainted_names
                    )
                    for t in item
                ):
                    alias = _item_alias(item)
                    if alias:
                        tainted_names.add(alias)
            if i < n and tokens[i].kind == "COMMA":
                i += 1
                continue
            break

    tainted_indices: set[int] = set()
    tainted_aliases: set[str] = set()
    for idx, item in enumerate(_split_select_items(tokens)):
        if _item_is_wildcard(item):
            continue
        is_tainted = False
        for tok in item:
            if tok.kind not in {"IDENT", "QUOTED_IDENT"}:
                continue
            clean = tok.text.strip('"')
            if is_pii_column(clean) or clean.upper() in tainted_names:
                is_tainted = True
                break
        if is_tainted:
            tainted_indices.add(idx)
            alias = _item_alias(item)
            if alias:
                tainted_aliases.add(alias)
    return tainted_indices, tainted_aliases


def sanitize_json_value(value: Any) -> Any:
    """Convert database values into strict RFC-8259 JSON-safe values (`NaN`/`Inf` -> `None`)."""
    if value is None or isinstance(value, (bool, int, str)):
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
            val = sanitize_json_value(raw.get(col))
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
