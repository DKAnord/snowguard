"""SQL projection PII taint tracking across CTE column lists, positional refs & wildcards."""

from __future__ import annotations

from collections.abc import Callable, Sequence

from snowguard.sql_lexer import Token, read_paren_span, tokenize_sql

_SELECT_STOP_WORDS = frozenset({
    "FROM", "INTO", "WHERE", "GROUP", "HAVING", "QUALIFY", "ORDER", "LIMIT", "FETCH",
    "UNION", "EXCEPT", "INTERSECT",
})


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
    if not item:
        return False
    if item[-1].kind == "STAR":
        return True
    return item[0].kind == "STAR" and any(
        t.upper in {"EXCLUDE", "RENAME", "ILIKE", "REPLACE"} for t in item
    )


def _token_is_tainted(tok: Token, tainted_names: set[str], is_pii_fn: Callable[[str], bool]) -> bool:
    if tok.kind == "IDENT" and tok.text.startswith("$") and tok.text[1:].isdigit():
        return True
    if tok.kind in {"IDENT", "QUOTED_IDENT"}:
        name = tok.text.strip('"')
        return is_pii_fn(name) or name.upper() in tainted_names
    return False


def _propagate_cte_column_lists(
    tokens: Sequence[Token], tainted_names: set[str], is_pii_fn: Callable[[str], bool]
) -> bool:
    """Propagate taint from CTE SELECT items into explicit `WITH c(a, b) AS (SELECT ...)` headers."""
    if not tokens or tokens[0].upper != "WITH":
        return False
    added = False
    i, n = 1, len(tokens)
    while i < n:
        if tokens[i].upper == "RECURSIVE":
            i += 1
            continue
        if tokens[i].kind not in {"IDENT", "QUOTED_IDENT"}:
            break
        i += 1
        col_list: list[str] = []
        if i < n and tokens[i].kind == "LPAREN":
            depth = 1
            i += 1
            while i < n and depth > 0:
                if tokens[i].kind == "LPAREN":
                    depth += 1
                elif tokens[i].kind == "RPAREN":
                    depth -= 1
                elif depth == 1 and tokens[i].kind in {"IDENT", "QUOTED_IDENT"}:
                    col_list.append(tokens[i].text.strip('"').upper())
                i += 1
        if i >= n or tokens[i].upper != "AS":
            break
        i += 1
        if i >= n or tokens[i].kind != "LPAREN":
            break
        start_inner = i + 1
        depth = 1
        i += 1
        while i < n and depth > 0:
            if tokens[i].kind == "LPAREN":
                depth += 1
            elif tokens[i].kind == "RPAREN":
                depth -= 1
            i += 1
        if col_list and start_inner < i - 1:
            inner = tokens[start_inner : i - 1]
            sel_idx = next((k for k, t in enumerate(inner) if t.kind == "IDENT" and t.upper == "SELECT"), -1)
            if sel_idx != -1:
                for pos, item in enumerate(_read_select_items_at(inner, sel_idx)):
                    if (
                        pos < len(col_list)
                        and col_list[pos] not in tainted_names
                        and any(_token_is_tainted(t, tainted_names, is_pii_fn) for t in item)
                    ):
                        tainted_names.add(col_list[pos])
                        added = True
        if i < n and tokens[i].kind == "COMMA":
            i += 1
            continue
        break
    return added


_TABLE_FUNCS = frozenset({"FLATTEN", "SPLIT_TO_TABLE", "STRTOK_SPLIT_TO_TABLE"})
_ALIAS_STOP = frozenset({
    "ON", "USING", "WHERE", "JOIN", "LEFT", "RIGHT", "INNER", "FULL", "CROSS", "NATURAL",
    "LATERAL", "GROUP", "HAVING", "QUALIFY", "ORDER", "LIMIT", "FETCH", "UNION", "EXCEPT",
    "INTERSECT", "WINDOW",
})


def _propagate_table_function_aliases(
    tokens: Sequence[Token], tainted_names: set[str], is_pii_fn: Callable[[str], bool]
) -> bool:
    """Taint `LATERAL FLATTEN(input => pii) f` aliases (or bare VALUE/THIS) so `f.value` is redacted."""
    added = False
    n = len(tokens)
    for idx, tok in enumerate(tokens):
        if tok.kind != "IDENT" or tok.upper not in _TABLE_FUNCS or idx + 1 >= n or tokens[idx + 1].kind != "LPAREN":
            continue
        inner, after = read_paren_span(tokens, idx + 1)
        if not any(_token_is_tainted(t, tainted_names, is_pii_fn) for t in inner):
            continue
        j = after
        while j < n and tokens[j].kind == "RPAREN":
            j += 1
        if j < n and tokens[j].upper == "AS":
            j += 1
        if j < n and tokens[j].kind in {"IDENT", "QUOTED_IDENT"} and tokens[j].upper not in _ALIAS_STOP:
            new = {tokens[j].text.strip('"').upper()}
        else:
            new = {"VALUE", "THIS"}
        if not new <= tainted_names:
            tainted_names.update(new)
            added = True
    return added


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


def find_pii_tainted_projections(sql: str, is_pii_fn: Callable[[str], bool]) -> tuple[set[int], set[str]]:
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
        added = _propagate_cte_column_lists(tokens, tainted_names, is_pii_fn)
        added = _propagate_table_function_aliases(tokens, tainted_names, is_pii_fn) or added
        for items in all_select_lists:
            for item in items:
                if _item_is_wildcard(item):
                    continue
                if any(_token_is_tainted(t, tainted_names, is_pii_fn) for t in item):
                    alias = _item_alias(item)
                    if alias and alias not in tainted_names:
                        tainted_names.add(alias)
                        added = True
        if not added:
            break

    i, n, depth = 0, len(tokens), 0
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
                if any(_token_is_tainted(t, tainted_names, is_pii_fn) for t in item):
                    if not seen_wildcard:
                        tainted_indices.add(pos)
                    alias = _item_alias(item)
                    if alias:
                        tainted_aliases.add(alias)
                    else:
                        tainted_aliases.add("".join(t.text for t in item).upper())
                        tainted_aliases.add(" ".join(t.text for t in item).upper())
    return tainted_indices, (tainted_aliases | tainted_names)
