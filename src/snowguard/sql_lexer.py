"""Comment- and string-aware Snowflake SQL lexer and statement helpers."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from snowguard.errors import SnowguardPolicyError

NON_COLUMN_SQL_WORDS = frozenset({
    "AND", "OR", "NOT", "NULL", "TRUE", "FALSE", "CASE", "WHEN", "THEN", "ELSE", "END",
    "CURRENT_DATE", "CURRENT_TIMESTAMP", "CURRENT_TIME", "CURRENT_USER", "CURRENT_ROLE",
    "INTERVAL", "DATE", "TIMESTAMP", "DAY", "DAYS", "MONTH", "MONTHS", "YEAR", "YEARS",
    "ASC", "DESC", "AS", "IN", "IS", "LIKE", "ILIKE", "BETWEEN", "EXISTS", "DISTINCT",
})


@dataclass(frozen=True)
class Token:
    """Single lexical token with original text, uppercased form, and 1-based line number."""

    kind: str
    text: str
    upper: str
    line: int


def tokenize_sql(sql: str, base_line: int = 1) -> list[Token]:
    """Tokenize Snowflake SQL while skipping `--`, `//`, and `/* */` comments cleanly."""
    tokens: list[Token] = []
    n = len(sql)
    i = 0
    line = base_line

    while i < n:
        ch = sql[i]
        if ch == "\n":
            line += 1
            i += 1
            continue
        if ch.isspace():
            i += 1
            continue
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            end = sql.find("\n", i + 2)
            i = n if end == -1 else end
            continue
        if ch == "/" and i + 1 < n and sql[i + 1] == "/":
            end = sql.find("\n", i + 2)
            i = n if end == -1 else end
            continue
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            end = sql.find("*/", i + 2)
            if end == -1:
                break
            line += sql.count("\n", i, end + 2)
            i = end + 2
            continue
        if ch == "$" and i + 1 < n and sql[i + 1] == "$":
            start = i
            start_line = line
            end = sql.find("$$", i + 2)
            if end == -1:
                raw = sql[start:]
                i = n
            else:
                raw = sql[start : end + 2]
                i = end + 2
            line += raw.count("\n")
            tokens.append(Token("STRING", raw, raw.upper(), start_line))
            continue
        if ch == "'":
            start = i
            start_line = line
            i += 1
            while i < n:
                if sql[i] == "\n":
                    line += 1
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            raw = sql[start:i]
            tokens.append(Token("STRING", raw, raw.upper(), start_line))
            continue
        if ch == '"':
            start = i
            start_line = line
            i += 1
            while i < n:
                if sql[i] == "\n":
                    line += 1
                if sql[i] == '"':
                    if i + 1 < n and sql[i + 1] == '"':
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            raw = sql[start:i]
            tokens.append(Token("QUOTED_IDENT", raw, raw.upper(), start_line))
            continue
        if ch.isdigit():
            start = i
            while i < n and (sql[i].isdigit() or sql[i] == "."):
                i += 1
            num = sql[start:i]
            tokens.append(Token("NUMBER", num, num, line))
            continue
        if ch == ":" and i + 1 < n and sql[i + 1] == ":":
            tokens.append(Token("OP", "::", "::", line))
            i += 2
            continue
        single_map = {
            "(": "LPAREN",
            ")": "RPAREN",
            ",": "COMMA",
            ";": "SEMI",
            ".": "DOT",
            "*": "STAR",
        }
        if ch in single_map:
            tokens.append(Token(single_map[ch], ch, ch, line))
            i += 1
            continue
        if ch.isalpha() or ch in {"_", "$"}:
            start = i
            while i < n and (sql[i].isalnum() or sql[i] in {"_", "$"}):
                i += 1
            ident = sql[start:i]
            tokens.append(Token("IDENT", ident, ident.upper(), line))
            continue
        tokens.append(Token("OP", ch, ch, line))
        i += 1

    return tokens


def split_statements(tokens: Sequence[Token]) -> list[list[Token]]:
    """Split token stream on top-level semicolons, dropping empty trailing statements."""
    statements: list[list[Token]] = []
    cur: list[Token] = []
    depth = 0
    for tok in tokens:
        if tok.kind == "LPAREN":
            depth += 1
        elif tok.kind == "RPAREN":
            depth = max(0, depth - 1)
        elif tok.kind == "SEMI" and depth == 0:
            if cur:
                statements.append(cur)
                cur = []
            continue
        cur.append(tok)
    if cur:
        statements.append(cur)
    return statements


def read_paren_span(tokens: Sequence[Token], open_idx: int) -> tuple[list[Token], int]:
    """Return `(inner_tokens, index_after_closing_paren)` for `(` at `open_idx`."""
    depth = 1
    j = open_idx + 1
    n = len(tokens)
    while j < n and depth > 0:
        if tokens[j].kind == "LPAREN":
            depth += 1
        elif tokens[j].kind == "RPAREN":
            depth -= 1
            if depth == 0:
                return list(tokens[open_idx + 1 : j]), j + 1
        j += 1
    return list(tokens[open_idx + 1 :]), n


def contains_column_ref(tokens: Sequence[Token]) -> bool:
    """Return True if a token slice looks like it references at least one column identifier."""
    n = len(tokens)
    for i, tok in enumerate(tokens):
        if tok.kind == "QUOTED_IDENT":
            return True
        if tok.kind != "IDENT" or tok.upper in NON_COLUMN_SQL_WORDS:
            continue
        if i + 1 < n and tokens[i + 1].kind == "LPAREN":
            continue
        return True
    return False


def parse_dotted_parts(tokens: Sequence[Token], start: int) -> tuple[list[str], int]:
    """Read dot-separated identifiers starting at `start`, returning `(parts, next_index)`."""
    n = len(tokens)
    if start >= n or tokens[start].kind not in {"IDENT", "QUOTED_IDENT"}:
        return [], start
    parts = [tokens[start].text.strip('"')]
    j = start + 1
    while j + 1 < n and tokens[j].kind == "DOT" and tokens[j + 1].kind in {"IDENT", "QUOTED_IDENT"}:
        parts.append(tokens[j + 1].text.strip('"'))
        j += 2
    return parts, j


def parse_dotted_table(tokens: Sequence[Token], start: int) -> tuple[str, int]:
    """Return `(short_table_name, next_index)` for a dotted table reference."""
    parts, next_i = parse_dotted_parts(tokens, start)
    return (parts[-1], next_i) if parts else ("(subquery)", start)


def enforce_object_exclusions(stmt: Sequence[Token], policy: Any) -> None:
    """Block direct access to excluded databases, schemas, tables, and Semantic Views."""
    n = len(stmt)
    for i, tok in enumerate(stmt):
        if tok.kind != "IDENT" or tok.upper not in {
            "FROM", "JOIN", "TABLE", "DESCRIBE", "DESC", "SCHEMA", "DATABASE",
        }:
            continue
        j = i + 1
        if tok.upper in {"DESCRIBE", "DESC"}:
            if j + 1 < n and stmt[j].upper == "SEMANTIC" and stmt[j + 1].upper == "VIEW":
                j += 2
            elif j < n and stmt[j].upper in {"TABLE", "VIEW"}:
                j += 1
        elif tok.upper in {"FROM", "JOIN"} and j + 1 < n and stmt[j].upper == "SEMANTIC_VIEW" and stmt[j + 1].kind == "LPAREN":
            j += 2
        if j >= n or stmt[j].kind == "LPAREN":
            continue
        parts, _ = parse_dotted_parts(stmt, j)
        if not parts:
            continue
        if tok.upper == "DATABASE":
            checks = [("database", parts[0])]
        elif tok.upper == "SCHEMA":
            checks = [("database", parts[0]), ("schema", parts[1])] if len(parts) >= 2 else [("schema", parts[0])]
        else:
            kinds = ("database", "schema", "table")[-len(parts) :]
            checks = list(zip(kinds, parts[-3:], strict=False))
        for kind, name in checks:
            if policy.is_excluded(name, kind):
                raise SnowguardPolicyError(f"Access to excluded {kind} '{name}' is blocked by policy.")
