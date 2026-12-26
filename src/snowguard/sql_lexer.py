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


def tokenize_sql(
    sql: str,
    base_line: int = 1,
    *,
    backslash_escapes: bool = True,
    strict: bool = False,
) -> list[Token]:
    """Tokenize Snowflake SQL while skipping `--`, `//`, and `/* */` comments cleanly."""
    sql = sql.lstrip("\ufeff")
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
                if strict:
                    raise SnowguardPolicyError(
                        "Unterminated or nested block comment is blocked by policy."
                    )
                break
            if strict and "/*" in sql[i + 2 : end]:
                raise SnowguardPolicyError(
                    "Unterminated or nested block comment is blocked by policy."
                )
            line += sql.count("\n", i, end + 2)
            i = end + 2
            continue
        if ch == "$" and i + 1 < n and sql[i + 1] == "$":
            start = i
            start_line = line
            end = sql.find("$$", i + 2)
            if end == -1:
                if strict:
                    raise SnowguardPolicyError(
                        "Unterminated $$ string literal is blocked by policy."
                    )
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
            closed = False
            while i < n:
                if backslash_escapes and sql[i] == "\\":
                    if i + 1 >= n:
                        i = n
                        break
                    if sql[i + 1] == "\n":
                        line += 1
                    i += 2
                    continue
                if sql[i] == "\n":
                    line += 1
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    closed = True
                    i += 1
                    break
                i += 1
            if strict and not closed:
                raise SnowguardPolicyError("Unterminated string literal is blocked by policy.")
            raw = sql[start:i]
            tokens.append(Token("STRING", raw, raw.upper(), start_line))
            continue
        if ch == '"':
            start = i
            start_line = line
            i += 1
            closed = False
            while i < n:
                if sql[i] == "\n":
                    line += 1
                if sql[i] == '"':
                    if i + 1 < n and sql[i + 1] == '"':
                        i += 2
                        continue
                    closed = True
                    i += 1
                    break
                i += 1
            if strict and not closed:
                raise SnowguardPolicyError("Unterminated quoted identifier is blocked by policy.")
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
    """Block excluded databases/schemas/tables (incl. comma joins, TABLE(), IN), @stages, & IDENTIFIER()."""
    n = len(stmt)
    for i, tok in enumerate(stmt):
        if tok.kind in {"OP", "IDENT"} and (tok.text == "@" or (tok.kind == "OP" and tok.text.startswith("@"))):
            raise SnowguardPolicyError(
                "Direct Snowflake stage (@stage) references are blocked in read-only mode."
            )
        if tok.kind == "IDENT" and tok.upper == "IDENTIFIER" and i + 1 < n and stmt[i + 1].kind == "LPAREN":
            raise SnowguardPolicyError(
                "Dynamic IDENTIFIER(...) object references are blocked in read-only mode."
            )

    def _check_parts(parts: list[str], kind_mode: str = "table") -> None:
        if not parts:
            return
        if kind_mode == "database":
            checks = [("database", parts[0])]
        elif kind_mode == "schema":
            checks = [("database", parts[0]), ("schema", parts[1])] if len(parts) >= 2 else [("schema", parts[0])]
        elif kind_mode == "in_target":
            kinds = ("database", "schema", "table")[: len(parts)]
            checks = list(zip(kinds, parts[:3], strict=False))
        else:
            kinds = ("database", "schema", "table")[-len(parts) :]
            checks = list(zip(kinds, parts[-3:], strict=False))
        for kind, name in checks:
            if policy.is_excluded(name, kind):
                raise SnowguardPolicyError(f"Access to excluded {kind} '{name}' is blocked by policy.")

    from_depths: set[int] = set()
    depth = 0
    _from_end = frozenset({"WHERE", "GROUP", "HAVING", "QUALIFY", "ORDER", "LIMIT", "FETCH", "UNION", "EXCEPT", "INTERSECT", "SELECT", "SET", "VALUES", "ON", "USING"})
    for i, tok in enumerate(stmt):
        if tok.kind == "LPAREN":
            depth += 1
            continue
        if tok.kind == "RPAREN":
            from_depths.discard(depth)
            depth = max(0, depth - 1)
            continue
        if tok.kind == "IDENT" and tok.upper == "FROM":
            from_depths.add(depth)
        elif tok.kind == "IDENT" and tok.upper in _from_end:
            from_depths.discard(depth)
        if tok.kind == "COMMA" and depth in from_depths and i + 1 < n:
            parts, _ = parse_dotted_parts(stmt, i + 1)
            _check_parts(parts, "table")
        if tok.kind != "IDENT":
            continue
        u = tok.upper
        j = i + 1
        if u in {"FROM", "JOIN", "TABLE", "DESCRIBE", "DESC", "SCHEMA", "DATABASE", "IN"}:
            if u in {"DESCRIBE", "DESC"}:
                if j + 1 < n and stmt[j].upper == "SEMANTIC" and stmt[j + 1].upper == "VIEW":
                    j += 2
                elif j < n and stmt[j].upper in {"TABLE", "VIEW"}:
                    j += 1
            elif u in {"FROM", "JOIN"} and j + 1 < n and stmt[j].upper == "SEMANTIC_VIEW" and stmt[j + 1].kind == "LPAREN":
                j += 2
            elif u == "TABLE" and j < n and stmt[j].kind == "LPAREN":
                j += 1
            elif u == "IN" and j < n and stmt[j].upper in {"DATABASE", "SCHEMA", "ACCOUNT"}:
                continue
            if j < n and stmt[j].kind != "LPAREN":
                parts, _ = parse_dotted_parts(stmt, j)
                mode = "database" if u == "DATABASE" else ("schema" if u == "SCHEMA" else ("in_target" if u == "IN" else "table"))
                _check_parts(parts, mode)
        # Always check 3-part DB.SCHEMA.TABLE references anywhere in statement.
        if i == 0 or stmt[i - 1].kind != "DOT":
            all_parts, _ = parse_dotted_parts(stmt, i)
            if len(all_parts) >= 3:
                _check_parts(all_parts, "table")


def has_top_level_keyword(tokens: Sequence[Token], keywords: frozenset[str]) -> bool:
    """Return True if any token at paren depth 0 matches `keywords`."""
    depth = 0
    for tok in tokens:
        if tok.kind == "LPAREN":
            depth += 1
        elif tok.kind == "RPAREN":
            depth = max(0, depth - 1)
        elif depth == 0 and tok.kind == "IDENT" and tok.upper in keywords:
            return True
    return False


def extract_deduped_ctes(tokens: Sequence[Token]) -> set[str]:
    """Return uppercased CTE names that include a QUALIFY ROW_NUMBER/RANK/DENSE_RANK dedup."""
    deduped: set[str] = set()
    if not tokens or tokens[0].upper != "WITH":
        return deduped
    i = 1
    n = len(tokens)
    while i < n:
        if tokens[i].upper == "RECURSIVE":
            i += 1
            continue
        if tokens[i].kind not in {"IDENT", "QUOTED_IDENT"}:
            break
        cte_name = tokens[i].upper.strip('"')
        i += 1
        if i < n and tokens[i].kind == "LPAREN":
            _, i = read_paren_span(tokens, i)
        if i >= n or tokens[i].upper != "AS":
            break
        i += 1
        if i >= n or tokens[i].kind != "LPAREN":
            break
        inner, i = read_paren_span(tokens, i)
        if any(t.kind == "IDENT" and t.upper == "QUALIFY" for t in inner) and any(
            t.kind == "IDENT" and t.upper in {"ROW_NUMBER", "RANK", "DENSE_RANK"} for t in inner
        ):
            deduped.add(cte_name)
        if i < n and tokens[i].kind == "COMMA":
            i += 1
            continue
        break
    return deduped
