"""Comment- and string-aware Snowflake SQL policy engine and static analyzer (`SG001`-`SG006`)."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from typing import Any

from snowguard.audit import append_sql_limit, strip_sql_semicolons
from snowguard.config import GuardPolicy
from snowguard.errors import SnowguardPolicyError
from snowguard.sql_lexer import (
    NON_COLUMN_SQL_WORDS,
    Token,
    contains_column_ref,
    enforce_object_exclusions,
    extract_deduped_ctes,
    has_top_level_keyword,
    parse_dotted_table,
    read_paren_span,
    split_statements,
    tokenize_sql,
)

READ_ONLY_STARTERS = frozenset({"SELECT", "WITH", "SHOW", "DESCRIBE", "DESC", "EXPLAIN"})
CATASTROPHIC_KEYWORDS = frozenset({
    "DROP", "TRUNCATE", "GRANT", "REVOKE", "PUT", "GET", "REMOVE", "UNDROP",
})
ADMIN_ALTER_TARGETS = frozenset({
    "ACCOUNT", "USER", "ROLE", "SECURITY", "NETWORK", "INTEGRATION",
})
WRITE_AND_MUTATION_KEYWORDS = frozenset({
    "INSERT", "UPDATE", "DELETE", "MERGE", "CREATE", "ALTER",
    "CALL", "COPY", "EXECUTE", "USE", "SET",
    "LIST", "LS", "INTO", "BEGIN", "DECLARE", "COMMIT", "ROLLBACK",
    "ATTACH", "DETACH", "INSTALL", "LOAD", "PRAGMA", "EXPORT", "IMPORT",
})
BLOCKED_SHOW_TARGETS = frozenset({
    "USERS", "USER", "ROLES", "ROLE", "GRANTS", "GRANT", "SECRETS", "SECRET",
    "INTEGRATIONS", "INTEGRATION", "SECURITY", "API", "NETWORK", "LOCKS", "LOCK",
    "TRANSACTIONS", "TRANSACTION", "VARIABLES", "VARIABLE", "TASKS", "TASK",
    "PROCEDURES", "PROCEDURE", "PIPES", "PIPE", "STREAMS", "STREAM", "ALERTS", "ALERT",
    "WAREHOUSES", "WAREHOUSE", "PARAMETERS", "PARAMETER", "CHANNELS", "CHANNEL",
    "ORGANIZATIONS", "ORGANIZATION",
})
BLOCKED_SYSTEM_FUNC_PREFIXES = (
    "SYSTEM$SEND_EMAIL",
    "SYSTEM$SEND_SNOWFLAKE_NOTIFICATION",
    "SYSTEM$CANCEL_",
    "SYSTEM$ABORT_",
    "SYSTEM$USER_TASK_CANCEL_",
)
BLOCKED_EXTERNAL_FUNC_PREFIXES = (
    "READ_CSV",
    "READ_PARQUET",
    "READ_JSON",
    "READ_TEXT",
    "READ_BLOB",
    "PARQUET_SCAN",
    "ICEBERG_SCAN",
    "DELTA_SCAN",
    "GETENV",
    "DUCKDB_SECRETS",
)
PRUNING_KILLERS = frozenset({
    "TO_DATE", "TRY_TO_DATE", "DATE_TRUNC", "YEAR", "MONTH", "DAY", "QUARTER",
    "DAYOFWEEK", "CAST", "TRY_CAST", "SUBSTR", "SUBSTRING", "COALESCE", "NVL",
    "IFNULL", "TO_CHAR", "TO_VARCHAR", "LOWER", "UPPER", "TRIM",
})
JOIN_MODIFIERS = frozenset({"LEFT", "RIGHT", "INNER", "FULL", "OUTER", "CROSS", "NATURAL", "ASOF"})
CLAUSE_STARTERS = frozenset({
    "WHERE", "GROUP", "HAVING", "QUALIFY", "ORDER", "LIMIT", "FETCH",
    "UNION", "EXCEPT", "INTERSECT",
})
STAGING_TABLE_RE = re.compile(
    r"(?:^(?:STG|RAW|LANDING|FEED|SRC|TMP)_|_(?:STG|STAGE|STAGING|RAW|LANDING|FEED|HIST|HISTORY|SNAP|SNAPSHOT|EVENTS|STREAM)$)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class SqlFinding:
    """Single static-analysis finding emitted by `analyze_sql`."""

    rule_id: str
    severity: str
    line: int
    target: str
    title: str
    cause: str
    suggestion: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _has_outer_select_star(tokens: Sequence[Token]) -> Token | None:
    """Detect outer `SELECT *`, `TOP N *`, `alias.*`, `OBJECT_CONSTRUCT(*)`, & UNION `*` branches."""
    i, n = 0, len(tokens)
    if n > 0 and tokens[0].upper == "WITH":
        depth = 0
        while i < n:
            if tokens[i].kind == "LPAREN":
                depth += 1
            elif tokens[i].kind == "RPAREN":
                depth = max(0, depth - 1)
            elif depth == 0 and tokens[i].upper == "SELECT":
                break
            i += 1
    depth = 0
    in_select = False
    branch_star: Token | None = None
    while i < n:
        tok = tokens[i]
        if tok.kind == "LPAREN":
            depth += 1
        elif tok.kind == "RPAREN":
            depth = max(0, depth - 1)
        elif depth == 0 and tok.kind == "IDENT":
            if tok.upper == "SELECT":
                in_select = True
                branch_star = None
                i += 1
                continue
            if in_select and tok.upper == "FROM":
                is_sv = (
                    i + 2 < n
                    and tokens[i + 1].upper == "SEMANTIC_VIEW"
                    and tokens[i + 2].kind == "LPAREN"
                )
                if branch_star is not None and not is_sv:
                    return branch_star
                branch_star = None
                in_select = False
            elif tok.upper in {"INTO", "UNION", "EXCEPT", "INTERSECT"}:
                if branch_star is not None:
                    return branch_star
                in_select = False
        if in_select and branch_star is None and tok.kind == "STAR":
            prev = tokens[i - 1]
            if (
                depth == 0
                and (
                    prev.kind in {"SELECT", "COMMA", "DOT"}
                    or prev.upper in {"SELECT", "DISTINCT", "ALL"}
                    or (prev.kind == "NUMBER" and i >= 2 and tokens[i - 2].upper == "TOP")
                )
            ) or (
                depth >= 1
                and i >= 2
                and tokens[i - 1].kind == "LPAREN"
                and tokens[i - 2].upper in {"OBJECT_CONSTRUCT", "OBJECT_CONSTRUCT_KEEP_NULL"}
            ):
                branch_star = tok
        i += 1
    return branch_star


def analyze_sql(sql: str, source: str = "<query>") -> list[SqlFinding]:
    """Run static Snowflake cost, pruning, fan-out, and spill checks (`SG001`-`SG006`)."""
    tokens = tokenize_sql(sql)
    if not tokens:
        return []
    findings: list[SqlFinding] = []
    seen: set[tuple[str, int, str]] = set()
    deduped_ctes = extract_deduped_ctes(tokens)
    has_query_qualify = any(t.kind == "IDENT" and t.upper == "QUALIFY" for t in tokens)

    def _emit(rule_id: str, sev: str, line: int, target: str, title: str, cause: str, suggestion: str) -> None:
        key = (rule_id, line, title)
        if key not in seen:
            seen.add(key)
            findings.append(SqlFinding(rule_id, sev, line, target, title, cause, suggestion))

    star_tok = _has_outer_select_star(tokens)
    if star_tok is not None:
        _emit(
            "SG002", "MEDIUM", star_tok.line, source,
            "SELECT * scans all micro-partition columns",
            "Columnar scans transfer and bill I/O for unused columns.",
            "Project only the required business grain and metric columns.",
        )

    clause = "PRE"
    depth = 0
    n = len(tokens)
    pending_join: tuple[str, int, bool] | None = None
    on_tokens: list[Token] = []
    has_on = False

    def _flush_join() -> None:
        nonlocal pending_join, on_tokens, has_on
        if pending_join is None:
            return
        j_tbl, j_line, is_cross = pending_join
        if not is_cross and not has_on:
            _emit(
                "SG003", "HIGH", j_line, j_tbl,
                f"JOIN on '{j_tbl}' missing ON/USING predicate",
                "Missing join keys create a Cartesian explosion across partitions.",
                f"JOIN {j_tbl} ON fact.<key> = {j_tbl}.<key>",
            )
        elif has_on and [t.upper for t in on_tokens] in (["1", "=", "1"], ["TRUE"]):
            _emit(
                "SG003", "HIGH", j_line, j_tbl,
                f"Tautological ON predicate on '{j_tbl}'",
                "ON 1=1 / ON TRUE multiplies every left row by all right rows.",
                "Use an equality key predicate and deduplicate staging keys first.",
            )
        pending_join = None
        on_tokens = []
        has_on = False

    i = 0
    while i < n:
        tok = tokens[i]
        if tok.kind == "IDENT" and tok.upper == "NOT" and i + 3 < n:
            if tokens[i + 1].upper == "IN" and tokens[i + 2].kind == "LPAREN" and tokens[i + 3].upper in {"SELECT", "WITH"}:
                _emit(
                    "SG004", "HIGH", tok.line, "NOT IN",
                    "NOT IN (SELECT ...) NULL-trap anti-join",
                    "Any NULL in the subquery makes NOT IN evaluate to UNKNOWN (0 rows).",
                    "Rewrite using WHERE NOT EXISTS (SELECT 1 FROM ... WHERE ...).",
                )
        elif tok.kind == "IDENT" and tok.upper == "UNION":
            look = [t.upper for t in tokens[i + 1 : i + 3] if t.kind == "IDENT"]
            if "ALL" not in look[:1]:
                _emit(
                    "SG005", "MEDIUM", tok.line, "UNION",
                    "Bare UNION triggers global sort/hash deduplication",
                    "Implicit DISTINCT across all columns spills intermediate partitions.",
                    "Use UNION ALL for disjoint sets or deduplicate explicitly with QUALIFY.",
                )
        elif (
            tok.kind == "IDENT"
            and tok.upper == "COUNT"
            and i + 2 < n
            and tokens[i + 1].kind == "LPAREN"
            and tokens[i + 2].upper == "DISTINCT"
        ):
            _emit(
                "SG006", "MEDIUM", tok.line, "COUNT(DISTINCT)",
                "Exact COUNT(DISTINCT ...) spill hazard on high cardinality",
                "Exact distinct hash tables per worker spill to disk on large facts.",
                "Use APPROX_COUNT_DISTINCT() for KPIs or BITMAP_CONSTRUCT_AGG() rollups.",
            )

        if tok.kind == "LPAREN":
            prev_up = tokens[i - 1].upper if i > 0 else ""
            if clause in {"WHERE", "ON"} and prev_up in PRUNING_KILLERS:
                inner, _ = read_paren_span(tokens, i)
                if contains_column_ref(inner):
                    _emit(
                        "SG001", "HIGH", tokens[i - 1].line, clause,
                        f"{prev_up}() wrapping column in {clause} defeats pruning",
                        "Column expressions disable compile-time micro-partition min/max pruning.",
                        "Compare bare column against SARGable range bounds.",
                    )
            depth += 1
            i += 1
            continue
        if tok.kind == "RPAREN":
            depth = max(0, depth - 1)
            i += 1
            continue
        if tok.kind == "OP" and tok.text == "::" and clause in {"WHERE", "ON"} and i > 0:
            prev = tokens[i - 1]
            if prev.kind in {"IDENT", "QUOTED_IDENT"} and prev.upper not in NON_COLUMN_SQL_WORDS:
                _emit(
                    "SG001", "HIGH", tok.line, clause,
                    f"Column cast '{prev.text}::...' in {clause} defeats pruning",
                    "Casting table columns at runtime disables zone-map pruning.",
                    "Cast the literal parameter side instead of the table column.",
                )
        if tok.kind == "IDENT":
            up = tok.upper
            if up == "WHERE":
                _flush_join()
                clause = "WHERE"
            elif up == "JOIN":
                _flush_join()
                prev_up = tokens[i - 1].upper if i > 0 else ""
                is_cross = prev_up == "CROSS"
                tbl_name, next_i = parse_dotted_table(tokens, i + 1)
                if is_cross:
                    _emit(
                        "SG003", "HIGH", tok.line, tbl_name,
                        f"CROSS JOIN on '{tbl_name}' creates Cartesian fan-out",
                        "Unbounded cross joins multiply left and right row counts.",
                        f"Replace CROSS JOIN with keyed JOIN {tbl_name} ON ...",
                    )
                if STAGING_TABLE_RE.search(tbl_name) and tbl_name.upper() not in deduped_ctes and not has_query_qualify:
                    _emit(
                        "SG003", "HIGH", tok.line, tbl_name,
                        f"Staging table '{tbl_name}' joined without QUALIFY deduplication",
                        "Staging/history feeds commonly carry duplicate business keys.",
                        f"Deduplicate {tbl_name} first via QUALIFY ROW_NUMBER() OVER (PARTITION BY <key> ORDER BY <ts> DESC) = 1.",
                    )
                pending_join = (tbl_name, tok.line, is_cross)
                clause = "FROM"
                i = next_i
                continue
            elif up in {"ON", "USING"} and pending_join is not None:
                has_on = True
                clause = "ON"
                i += 1
                continue
            elif up in CLAUSE_STARTERS:
                _flush_join()
                clause = up
            elif up == "SELECT":
                clause = "SELECT"
            elif up == "FROM":
                clause = "FROM"
            elif clause == "ON" and up not in JOIN_MODIFIERS:
                on_tokens.append(tok)
        elif clause == "ON":
            on_tokens.append(tok)
        i += 1

    _flush_join()
    return findings


def _validate_statement_tokens(tokens: list[Token], policy: GuardPolicy) -> list[Token]:
    if not tokens:
        raise SnowguardPolicyError("SQL statement is empty or comment-only.")
    statements = split_statements(tokens)
    if len(statements) > 1:
        raise SnowguardPolicyError("Multiple SQL statements separated by ';' are blocked.")
    stmt = statements[0]
    first = stmt[0].upper

    for i, tok in enumerate(stmt):
        if tok.kind != "IDENT":
            continue
        if tok.upper.startswith(BLOCKED_SYSTEM_FUNC_PREFIXES):
            raise SnowguardPolicyError(f"Blocked Snowflake system function '{tok.upper}'.")
        if tok.upper.startswith(BLOCKED_EXTERNAL_FUNC_PREFIXES):
            raise SnowguardPolicyError(f"Blocked external-access function '{tok.upper}'.")
        if tok.upper in CATASTROPHIC_KEYWORDS:
            # Allow Snowflake semi-structured GET(variant, key) function calls.
            if tok.upper == "GET" and i + 1 < len(stmt) and stmt[i + 1].kind == "LPAREN":
                continue
            raise SnowguardPolicyError(f"Blocked catastrophic Snowflake command '{tok.upper}'.")
        if tok.upper == "ALTER" and i + 1 < len(stmt) and stmt[i + 1].upper in ADMIN_ALTER_TARGETS:
            raise SnowguardPolicyError(
                f"Blocked privileged command 'ALTER {stmt[i + 1].upper}'."
            )

    enforce_object_exclusions(stmt, policy)

    if policy.read_only and not policy.allow_write:
        if first not in READ_ONLY_STARTERS:
            raise SnowguardPolicyError(
                f"Read-only policy allows only {sorted(READ_ONLY_STARTERS)}; got '{first}'."
            )
        if first in {"SHOW", "DESCRIBE", "DESC"} and len(stmt) >= 2:
            idx = 2 if (stmt[1].upper == "TERSE" and len(stmt) >= 3) else 1
            for cand in stmt[idx : idx + 3]:
                if cand.kind == "IDENT" and cand.upper in BLOCKED_SHOW_TARGETS:
                    raise SnowguardPolicyError(
                        f"Blocked administrative command '{first} {cand.upper}' in read-only mode."
                    )
        for tok in stmt:
            if tok.kind == "IDENT" and tok.upper in WRITE_AND_MUTATION_KEYWORDS:
                raise SnowguardPolicyError(
                    f"Blocked write/mutation keyword '{tok.upper}' in read-only mode."
                )
    elif first in {"DELETE", "UPDATE"} and not has_top_level_keyword(stmt, frozenset({"WHERE"})):
        raise SnowguardPolicyError(f"Blocked {first} without a top-level WHERE clause.")
    return stmt


def enforce_sql_policy(sql: str, policy: GuardPolicy) -> str:
    """Validate SQL under both Snowflake and ANSI quote lexers against read-only and LIMIT policies."""
    stmt_sf = _validate_statement_tokens(
        tokenize_sql(sql, backslash_escapes=True, strict=True), policy
    )
    _validate_statement_tokens(
        tokenize_sql(sql, backslash_escapes=False, strict=True), policy
    )

    if policy.block_select_star and any(f.rule_id == "SG002" for f in analyze_sql(sql)):
        raise SnowguardPolicyError("SELECT * is blocked by active policy (block_select_star=True).")

    cleaned = strip_sql_semicolons(sql)
    first = stmt_sf[0].upper
    if (
        first in {"SELECT", "WITH"}
        and policy.max_rows > 0
        and not has_top_level_keyword(stmt_sf, frozenset({"LIMIT", "FETCH"}))
    ):
        cleaned = append_sql_limit(cleaned, policy.max_rows)
    return cleaned
