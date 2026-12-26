"""Live Snowflake & local DuckDB/SQLite twin 3-signal collectors for zero-scan preflight."""

from __future__ import annotations

import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import date, datetime
from decimal import Decimal
from typing import TYPE_CHECKING, Any

from snowguard.errors import SnowguardError, SnowguardPolicyError
from snowguard.preflight_dag import build_catalog_index, loads_strict_json, normalize_explain_plan
from snowguard.preflight_schema import (
    ColumnLoadSpec,
    build_column_spec,
    columns_from_snowflake_describe,
)
from snowguard.session import translate_qmark_to_pyformat
from snowguard.sql_guard import SqlFinding
from snowguard.sql_lexer import (
    Token,
    has_top_level_keyword,
    parse_dotted_parts,
    read_paren_span,
    tokenize_sql,
)
from snowguard.taint import _item_alias, _read_select_items_at

if TYPE_CHECKING:
    from snowguard.client import GuardedSnowflakeClient

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_$]*$")
_LIMIT_KW = frozenset({"LIMIT", "TOP", "OFFSET"})
_AGG_FUNCS = frozenset({"COUNT", "SUM", "AVG", "MIN", "MAX", "APPROX_COUNT_DISTINCT", "LISTAGG", "ARRAY_AGG"})


@dataclass(frozen=True)
class PlaceholderAnalysis:
    """Validated `?` placeholder counts, `pyformat` SQL, and compile-time parameter tuple."""

    qmark_count: int
    bound_count: int | None
    count_match: bool
    unbound_compile_mode: bool
    limit_qmark_indices: tuple[int, ...]
    pyformat_sql: str
    compile_params: tuple[Any, ...]
    bound_limit_override: int | None


def validate_identifier(value: str, label: str = "identifier") -> str:
    """Validate a single Snowflake/SQL identifier token."""
    cleaned = str(value or "").strip().strip('"')
    if not _IDENT_RE.fullmatch(cleaned):
        raise SnowguardPolicyError(f"Invalid {label} identifier: {value!r}.")
    return cleaned


def _validate_param_scalar(val: Any) -> Any:
    if val is None or isinstance(val, (bool, int)):
        return val
    if isinstance(val, float):
        if not math.isfinite(val):
            raise SnowguardError("Non-finite float parameter value is rejected.")
        return val
    if isinstance(val, Decimal):
        if not val.is_finite():
            raise SnowguardError("Non-finite Decimal parameter value is rejected.")
        return val
    if isinstance(val, (date, datetime)):
        return val.isoformat()
    if isinstance(val, str):
        if "\x00" in val:
            raise SnowguardError("NUL byte in string parameter value is rejected.")
        return val
    raise SnowguardError(f"Unsupported non-scalar parameter type: {type(val).__name__}.")


def analyze_preflight_params(sql: str, params: Sequence[Any] | None = None) -> PlaceholderAnalysis:
    """Analyze quote/comment-safe `?` placeholders and validate bound scalar parameters."""
    if params is not None and isinstance(params, (str, bytes, Mapping)):
        raise SnowguardError("Invalid 'params': expected a sequence of positional scalar values.")
    validated = tuple(_validate_param_scalar(p) for p in params) if params is not None else None
    pyformat_sql, qmarks = translate_qmark_to_pyformat(sql)
    tokens = tokenize_sql(sql)
    limit_indices: list[int] = []
    q_idx = 0
    for i, tok in enumerate(tokens):
        if tok.kind == "OP" and tok.text == "?":
            prev1, prev2 = (tokens[i - 1].upper if i >= 1 else ""), (tokens[i - 2].upper if i >= 2 else "")
            if prev1 in _LIMIT_KW or (prev2 == "FETCH" and prev1 in {"FIRST", "NEXT"}):
                limit_indices.append(q_idx)
            q_idx += 1
    if validated is not None and len(validated) != qmarks:
        raise SnowguardError(f"Parameter count mismatch: SQL has {qmarks} '?' placeholder(s), got {len(validated)}.")
    limit_set = frozenset(limit_indices)
    compile_vals = validated if validated is not None else tuple(100 if idx in limit_set else None for idx in range(qmarks))
    unbound_mode = validated is None and qmarks > 0
    bound_lim: int | None = None
    if validated is not None and limit_indices:
        raw_lim = validated[limit_indices[-1]]
        if isinstance(raw_lim, int) and not isinstance(raw_lim, bool) and raw_lim >= 0:
            bound_lim = raw_lim
        elif isinstance(raw_lim, str) and raw_lim.strip().isdigit():
            bound_lim = int(raw_lim.strip())
    return PlaceholderAnalysis(
        qmark_count=qmarks, bound_count=None if validated is None else len(validated),
        count_match=True, unbound_compile_mode=unbound_mode, limit_qmark_indices=tuple(limit_indices),
        pyformat_sql=pyformat_sql, compile_params=compile_vals, bound_limit_override=bound_lim,
    )


def extract_sql_base_tables(tokens: Sequence[Token]) -> list[str]:
    """Extract base table names (excluding CTE aliases) from tokenized SQL."""
    ctes: set[str] = set()
    i, n = 0, len(tokens)
    if n > 0 and tokens[0].upper == "WITH":
        i = 1
        while i < n:
            if tokens[i].upper == "RECURSIVE":
                i += 1
                continue
            if tokens[i].kind not in {"IDENT", "QUOTED_IDENT"}:
                break
            ctes.add(tokens[i].upper.strip('"'))
            i += 1
            if i < n and tokens[i].kind == "LPAREN":
                _, i = read_paren_span(tokens, i)
            if i >= n or tokens[i].upper != "AS" or i + 1 >= n or tokens[i + 1].kind != "LPAREN":
                break
            _, i = read_paren_span(tokens, i + 1)
            if i < n and tokens[i].kind == "COMMA":
                i += 1
                continue
            break
    tables: list[str] = []
    from_depths: set[int] = set()
    depth = 0
    stop = frozenset({"WHERE", "GROUP", "HAVING", "QUALIFY", "ORDER", "LIMIT", "FETCH", "UNION", "EXCEPT", "INTERSECT", "SELECT", "ON", "USING"})
    for idx, tok in enumerate(tokens):
        if tok.kind == "LPAREN":
            depth += 1
        elif tok.kind == "RPAREN":
            from_depths.discard(depth)
            depth = max(0, depth - 1)
        elif tok.kind == "IDENT" and tok.upper == "FROM":
            from_depths.add(depth)
        elif tok.kind == "IDENT" and tok.upper in stop:
            from_depths.discard(depth)
        if ((tok.kind == "IDENT" and tok.upper in {"FROM", "JOIN"}) or (tok.kind == "COMMA" and depth in from_depths)) and idx + 1 < n and tokens[idx + 1].kind != "LPAREN":
            parts, _ = parse_dotted_parts(tokens, idx + 1)
            if parts and not (len(parts) == 1 and parts[0].upper() in ctes):
                tables.append(".".join(p.upper() for p in parts))
    return tables


def synthesize_twin_plan(
    sql: str,
    catalog: Mapping[str, Any] | None = None,
    *,
    sql_limit: int | None = None,
    has_cartesian_finding: bool = False,
    has_pruning_killer: bool = False,
) -> dict[str, Any]:
    """Synthesize a compile-only operator DAG for local DuckDB/SQLite twin preflight."""
    tokens = tokenize_sql(sql)
    tables = extract_sql_base_tables(tokens)
    if not tables:
        return {"GlobalStats": {"partitionsTotal": 0, "partitionsAssigned": 0, "bytesAssigned": 0}, "Operations": [[{"id": 0, "operation": "Result", "expressions": []}, {"id": 1, "operation": "Generator", "expressions": ["ROWCOUNT => 1"], "parentOperators": [0]}]]}
    cat_idx = build_catalog_index(catalog)
    ops: list[dict[str, Any]] = [{"id": 0, "operation": "Result", "expressions": []}]
    nid, parent = 1, 0
    if sql_limit is not None:
        ops.append({"id": nid, "operation": "Limit", "expressions": [f"rowCount: {sql_limit}"], "parentOperators": [parent]})
        parent, nid = nid, nid + 1
    has_group = has_top_level_keyword(tokens, frozenset({"GROUP"}))
    has_agg_fn = any(tokens[i].kind == "IDENT" and tokens[i].upper in _AGG_FUNCS and i + 1 < len(tokens) and tokens[i + 1].kind == "LPAREN" for i in range(len(tokens)))
    if has_group or has_agg_fn:
        ops.append({"id": nid, "operation": "Aggregate", "expressions": ["groupKeys: [G1]"] if has_group else ["aggExprs: [AGG]"], "parentOperators": [parent]})
        parent, nid = nid, nid + 1
    if has_top_level_keyword(tokens, frozenset({"ORDER"})) or any(t.kind == "IDENT" and t.upper == "OVER" for t in tokens):
        ops.append({"id": nid, "operation": "Sort", "expressions": [], "parentOperators": [parent]})
        parent, nid = nid, nid + 1
    has_where = any(t.kind == "IDENT" and t.upper == "WHERE" for t in tokens)
    is_cross = has_cartesian_finding or any(t.kind == "IDENT" and t.upper == "CROSS" for t in tokens) or (len(tables) >= 2 and not has_where and not any(t.kind == "IDENT" and t.upper in {"JOIN", "UNION"} for t in tokens))
    if has_where:
        f_expr = ["A = 1"] if (any(t.text == "=" for t in tokens) and not any(t.upper in {"BETWEEN", "LIKE", "ILIKE"} for t in tokens)) else ["RANGE"]
        ops.append({"id": nid, "operation": "Filter", "expressions": f_expr, "parentOperators": [parent]})
        parent, nid = nid, nid + 1
    scan_parent = parent
    if len(tables) >= 2:
        is_union = has_top_level_keyword(tokens, frozenset({"UNION"}))
        jop = "UnionAll" if is_union else ("CartesianJoin" if is_cross else "InnerJoin")
        ops.append({"id": nid, "operation": jop, "expressions": [] if (is_union or is_cross) else ["joinKey: (L.K = R.K)"], "parentOperators": [parent]})
        scan_parent, nid = nid, nid + 1
    tot_p, ass_p, tot_b = 0, 0, 0
    for tbl in tables:
        tmeta = cat_idx.get(tbl) or cat_idx.get(tbl.split(".")[-1]) or {}
        rc = int(tmeta["row_count"]) if tmeta.get("row_count") is not None else 1_000
        by = int(tmeta["bytes"]) if tmeta.get("bytes") is not None else max(0, rc * 64)
        pt = 0 if rc == 0 else max(1, (rc + 999_999) // 1_000_000)
        pa = max(1, pt // 8) if (has_where and not has_pruning_killer and pt > 1) else pt
        ba = 0 if pt == 0 else (by * pa) // max(1, pt)
        tot_p, ass_p, tot_b = tot_p + pt, ass_p + pa, tot_b + ba
        ops.append({"id": nid, "operation": "TableScan", "objects": [tbl], "partitionsAssigned": pa, "partitionsTotal": pt, "bytesAssigned": ba, "parentOperators": [scan_parent]})
        nid += 1
    return {"GlobalStats": {"partitionsTotal": tot_p, "partitionsAssigned": ass_p, "bytesAssigned": tot_b}, "Operations": [ops]}


def _outer_projection_labels(sql: str) -> list[str]:
    tokens = tokenize_sql(sql)
    i, n, depth = 0, len(tokens), 0
    if n > 0 and tokens[0].upper == "WITH":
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
    labels: list[str] = []
    for item in _read_select_items_at(tokens, i):
        alias = _item_alias(item)
        if alias:
            labels.append(alias)
        elif len(item) == 1 and item[0].kind in {"IDENT", "QUOTED_IDENT"}:
            labels.append(item[0].text.strip('"'))
        elif len(item) >= 3 and item[-2].kind == "DOT" and item[-1].kind in {"IDENT", "QUOTED_IDENT"}:
            labels.append(item[-1].text.strip('"'))
        else:
            labels.append("")
    return labels


def _merge_user_catalog(cat_tables: dict[str, Any], user_catalog: Mapping[str, Any] | None) -> None:
    if not user_catalog:
        return
    raw_ut = user_catalog.get("tables") if isinstance(user_catalog.get("tables"), Mapping) else user_catalog
    if isinstance(raw_ut, Mapping):
        for k, v in raw_ut.items():
            if isinstance(v, Mapping):
                cat_tables[str(k).upper()] = dict(v)


def collect_twin_signals(
    client: GuardedSnowflakeClient,
    safe_sql: str,
    ph: PlaceholderAnalysis,
    static_findings: Sequence[SqlFinding],
    sql_limit: int | None,
    user_catalog: Mapping[str, Any] | None,
) -> tuple[dict[str, Any], list[ColumnLoadSpec] | None, dict[str, Any]]:
    """Collect zero-credit schema, `EXPLAIN`, and table cardinality signals on DuckDB/SQLite twin."""
    assert client._twin is not None
    twin = client._twin
    redact = client.policy.redact_pii
    known_tables = {t.upper() for t in twin.list_objects("tables")}
    cat_tables: dict[str, Any] = {}
    base_col_types: dict[str, str] = {}

    for fqn in extract_sql_base_tables(tokenize_sql(safe_sql)):
        short = validate_identifier(fqn.split(".")[-1], "table").upper()
        if short not in known_tables or client.policy.is_excluded(short, "table"):
            continue
        tcols = twin.describe_table(short)
        row_wire = 0
        for tc in tcols:
            cname, ctype = str(tc["name"]).upper(), str(tc["type"])
            base_col_types.setdefault(cname, ctype)
            row_wire += build_column_spec(cname, ctype, redact_pii=redact).wire_bytes
        count_stmt = 'SELECT COUNT(*) AS C FROM "' + short + '"'
        _, cnt_rows = twin.execute(count_stmt)
        cnt = int(cnt_rows[0]["C"]) if cnt_rows else 0
        entry = {"row_count": cnt, "bytes": cnt * max(16, row_wire), "columns": tcols}
        cat_tables[short] = entry
        cat_tables[fqn] = entry

    _merge_user_catalog(cat_tables, user_catalog)
    bind_params = list(ph.compile_params) if ph.qmark_count > 0 else None
    exp_stmt = ("EXPLAIN QUERY PLAN " if twin.engine == "sqlite" else "EXPLAIN ") + safe_sql
    twin.execute(exp_stmt, params=bind_params)

    if twin.engine == "duckdb":
        desc_stmt = "DESCRIBE " + safe_sql
        _, desc_rows = twin.execute(desc_stmt, params=bind_params)
        cols = [
            build_column_spec(str(r["column_name"]), str(r["column_type"]), index=idx, nullable=(str(r.get("null", "YES")).upper() != "NO"), redact_pii=redact)
            for idx, r in enumerate(desc_rows, start=1)
        ]
    else:
        lim0_stmt = "SELECT * FROM (\n" + safe_sql + "\n) AS _sg_pf LIMIT 0"
        col_names, _ = twin.execute(lim0_stmt, params=bind_params)
        raw_labels = _outer_projection_labels(safe_sql)
        eff = [raw_labels[i] if (i < len(raw_labels) and raw_labels[i]) else c for i, c in enumerate(col_names)] if len(raw_labels) == len(col_names) else col_names
        cols = [build_column_spec(c, base_col_types.get(c.upper(), "TEXT"), index=idx, redact_pii=redact) for idx, c in enumerate(eff, start=1)]

    merged_cat = {"tables": cat_tables}
    has_cart = any(f.rule_id == "SG003" and "Staging" not in f.title for f in static_findings)
    has_pk = any(f.rule_id == "SG001" for f in static_findings)
    return synthesize_twin_plan(safe_sql, merged_cat, sql_limit=sql_limit, has_cartesian_finding=has_cart, has_pruning_killer=has_pk), cols, merged_cat


def collect_live_signals(
    client: GuardedSnowflakeClient,
    safe_sql: str,
    ph: PlaceholderAnalysis,
    user_catalog: Mapping[str, Any] | None,
) -> tuple[dict[str, Any], list[ColumnLoadSpec] | None, dict[str, Any]]:
    """Collect zero-scan `cursor.describe` + `EXPLAIN USING JSON` + `INFORMATION_SCHEMA.TABLES` on Snowflake."""
    conn = client._connect_live()
    cols: list[ColumnLoadSpec] | None = None
    cur = conn.cursor()
    try:
        desc_fn = getattr(cur, "describe", None)
        if callable(desc_fn):
            meta = desc_fn(ph.pyformat_sql, ph.compile_params) if ph.qmark_count > 0 else desc_fn(safe_sql)
            if isinstance(meta, (list, tuple)) and meta:
                cols = columns_from_snowflake_describe(meta, redact_pii=client.policy.redact_pii)
    finally:
        cur.close()

    exp_stmt = "EXPLAIN USING JSON " + safe_sql
    _, exp_rows = client._execute_live(exp_stmt, params=ph.compile_params if ph.qmark_count > 0 else None, max_fetch_rows=5)
    if not exp_rows:
        raise SnowguardError("EXPLAIN USING JSON returned no plan rows.")
    low_row = {str(k).lower(): v for k, v in exp_rows[0].items()}
    raw_content = low_row.get("content") if "content" in low_row else next(iter(exp_rows[0].values()), None)
    norm_plan = normalize_explain_plan(loads_strict_json(raw_content) if isinstance(raw_content, (str, bytes)) else raw_content)

    prof = client._profile
    default_db, default_sch = (prof.database if prof else None), (prof.schema if prof else None)
    sess_cache: dict[str, dict[str, Any]] = client.__dict__.setdefault("_preflight_cat_cache", {})
    by_ns: dict[tuple[str | None, str], set[str]] = {}
    for op in norm_plan["Operations"]:
        if op.get("operation") != "TableScan":
            continue
        for raw_obj in op.get("objects") or ():
            parts = [validate_identifier(p, "object") for p in str(raw_obj).replace('"', "").split(".") if p.strip()]
            if not parts:
                continue
            db_n = parts[0] if len(parts) == 3 else default_db
            sch_n = parts[1] if len(parts) == 3 else (parts[0] if len(parts) == 2 else default_sch)
            tbl_n = parts[-1]
            if db_n and client.policy.is_excluded(db_n, "database"):
                raise SnowguardPolicyError(f"Access to excluded database '{db_n}' is blocked by policy.")
            if sch_n and client.policy.is_excluded(sch_n, "schema"):
                raise SnowguardPolicyError(f"Access to excluded schema '{sch_n}' is blocked by policy.")
            if client.policy.is_excluded(tbl_n, "table"):
                raise SnowguardPolicyError(f"Access to excluded table '{tbl_n}' is blocked by policy.")
            if sch_n:
                safe_db = validate_identifier(db_n, "database").upper() if db_n else None
                safe_sch = validate_identifier(sch_n, "schema").upper()
                fqn_key = f"{safe_db}.{safe_sch}.{tbl_n.upper()}" if safe_db else f"{safe_sch}.{tbl_n.upper()}"
                if fqn_key not in sess_cache:
                    by_ns.setdefault((safe_db, safe_sch), set()).add(tbl_n.upper())

    for (db_name, sch_name), tbl_set in sorted(by_ns.items()):
        sorted_tbls = sorted(tbl_set)
        placeholders = ", ".join("?" for _ in sorted_tbls)
        prefix = (db_name + ".") if db_name else ""
        lim_n = max(10, len(sorted_tbls) * 2)
        meta_sql = "SELECT TABLE_CATALOG, TABLE_SCHEMA, TABLE_NAME, ROW_COUNT, BYTES FROM " + prefix + "INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_NAME IN (" + placeholders + ") LIMIT " + str(lim_n)
        try:
            _, meta_rows = client._execute_live(meta_sql, params=[sch_name, *sorted_tbls], max_fetch_rows=lim_n)
        except Exception:
            meta_rows = []
        for rec in meta_rows:
            up = {str(k).upper(): v for k, v in rec.items()}
            c_db, c_sc, c_tb = str(up.get("TABLE_CATALOG") or db_name or "").upper(), str(up.get("TABLE_SCHEMA") or sch_name).upper(), str(up.get("TABLE_NAME") or "").upper()
            if c_tb and not client.policy.is_excluded(c_tb, "table"):
                fqn = f"{c_db}.{c_sc}.{c_tb}" if c_db else f"{c_sc}.{c_tb}"
                rc, by = up.get("ROW_COUNT"), up.get("BYTES")
                sess_cache[fqn] = {"row_count": int(rc) if rc is not None else None, "bytes": int(by) if by is not None else None}

    cat_tables: dict[str, Any] = dict(sess_cache)
    _merge_user_catalog(cat_tables, user_catalog)
    return norm_plan, cols, {"tables": cat_tables}
