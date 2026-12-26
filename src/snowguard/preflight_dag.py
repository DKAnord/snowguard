"""Signal 2 & 3: `EXPLAIN USING JSON` DAG propagator, recursive oracle & local twin plan synthesizer."""

from __future__ import annotations

import json
import math
import re
from collections import deque
from collections.abc import Mapping
from typing import Any

from snowguard.errors import SnowguardError

_GROUP_KEYS_PREFIX_RE = re.compile(r"groupKeys:\s*\[", re.IGNORECASE)
_DOTTED_GROUP_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_$]*(\.[A-Za-z_][A-Za-z0-9_$]*)*$")
_LIMIT_EXPR_RE = re.compile(r"(?:rowCount|limit|count|fetch)\s*[:=>]+\s*(\d+)|\b(\d+)\b", re.IGNORECASE)
_GEN_ROWS_RE = re.compile(r"ROWCOUNT\s*=>\s*(\d+)|(\d+)\s+ROW", re.IGNORECASE)
_QUALIFY_RANK_RE = re.compile(r"ROW_NUMBER\s*\(|RANK\s*\(|DENSE_RANK\s*\(", re.IGNORECASE)
_AGG_FUNCS = frozenset({"COUNT", "SUM", "AVG", "MIN", "MAX", "APPROX_COUNT_DISTINCT", "LISTAGG", "ARRAY_AGG"})


def round_half_up(val: float) -> int:
    """Deterministic non-negative half-up integer rounding."""
    return int(math.floor(max(0.0, float(val)) + 0.5))


def loads_strict_json(raw: str | bytes) -> Any:
    """Parse JSON while rejecting NaN, Infinity, and -Infinity constants fail-closed."""
    text = raw.decode("utf-8") if isinstance(raw, bytes) else raw

    def _reject_nonfinite(constant: str) -> Any:
        raise SnowguardError(f"Non-finite JSON constant {constant!r} is rejected.")

    try:
        return json.loads(text, parse_constant=_reject_nonfinite)
    except ValueError:
        raise SnowguardError("Malformed JSON payload in preflight input.") from None


def normalize_explain_plan(raw_plan: Any) -> dict[str, Any]:
    """Unwrap `{content: '<json>'}` or single-row list wrappers into `{GlobalStats, Operations}`."""
    plan = loads_strict_json(raw_plan) if isinstance(raw_plan, (str, bytes)) else raw_plan
    if isinstance(plan, list) and len(plan) == 1 and isinstance(plan[0], Mapping):
        plan = plan[0]
    if isinstance(plan, Mapping):
        low = {str(k).lower(): v for k, v in plan.items()}
        if isinstance(low.get("content"), str):
            plan = loads_strict_json(low["content"])
    if not isinstance(plan, Mapping) or "Operations" not in plan:
        raise SnowguardError("Invalid Snowflake EXPLAIN JSON: missing 'Operations'.")
    gs = plan.get("GlobalStats") if isinstance(plan.get("GlobalStats"), Mapping) else {}
    flat_ops = [
        dict(op)
        for step in (plan.get("Operations") or [])
        for op in (step if isinstance(step, list) else [step])
        if isinstance(op, Mapping) and "id" in op
    ]
    if not flat_ops:
        raise SnowguardError("Invalid Snowflake EXPLAIN JSON: empty 'Operations'.")
    return {"GlobalStats": dict(gs), "Operations": flat_ops}


def build_catalog_index(catalog: Mapping[str, Any] | None) -> dict[str, dict[str, Any]]:
    """Index table stats by FQN, `SCHEMA.TABLE`, and unambiguous `TABLE` uppercase."""
    idx: dict[str, dict[str, Any]] = {}
    ambiguous: set[str] = set()
    if not catalog:
        return idx
    raw_tables = catalog.get("tables") if isinstance(catalog.get("tables"), (Mapping, list)) else catalog
    entries: list[tuple[str, Mapping[str, Any]]] = []
    if isinstance(raw_tables, Mapping):
        entries = [(str(k), v) for k, v in raw_tables.items() if isinstance(v, Mapping)]
    elif isinstance(raw_tables, list):
        for item in raw_tables:
            if isinstance(item, Mapping):
                parts = [str(item.get(c) or "").strip() for c in ("TABLE_CATALOG", "TABLE_SCHEMA", "TABLE_NAME") if item.get(c)]
                fqn = ".".join(parts) if parts else str(item.get("table") or item.get("name") or "")
                if fqn:
                    entries.append((fqn, item))
    for fqn_raw, meta in entries:
        clean = fqn_raw.replace('"', "").strip().upper()
        if not clean:
            continue
        rc_val = meta.get("row_count") if "row_count" in meta else meta.get("ROW_COUNT")
        by_val = meta.get("bytes") if "bytes" in meta else meta.get("BYTES")
        ndv_raw = meta.get("distinct_estimates") if isinstance(meta.get("distinct_estimates"), Mapping) else {}
        norm = {
            "fqn": clean,
            "row_count": int(rc_val) if rc_val is not None else None,
            "bytes": int(by_val) if by_val is not None else None,
            "distinct_estimates": {str(k).upper(): int(v) for k, v in ndv_raw.items() if v is not None},
        }
        idx[clean] = norm
        parts = clean.split(".")
        for suffix_len in (2, 1):
            if len(parts) >= suffix_len:
                short = ".".join(parts[-suffix_len:])
                if short in idx and idx[short]["fqn"] != clean:
                    ambiguous.add(short)
                else:
                    idx[short] = norm
    for amb in ambiguous:
        if "." not in amb:
            idx.pop(amb, None)
    return idx


def _split_group_keys_body(expr: str, start: int) -> list[str]:
    items: list[str] = []
    cur: list[str] = []
    p_depth, b_depth, i, n = 0, 0, start, len(expr)
    while i < n:
        ch = expr[i]
        if ch == "$" and i + 1 < n and expr[i + 1] == "$":
            end = expr.find("$$", i + 2)
            stop = n if end == -1 else end + 2
            cur.append(expr[i:stop])
            i = stop
        elif ch in {"'", '"'}:
            q, s_idx = ch, i
            i += 1
            while i < n:
                if q == "'" and expr[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if expr[i] == q:
                    if i + 1 < n and expr[i + 1] == q:
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            cur.append(expr[s_idx:i])
        elif ch == "(":
            p_depth += 1
            cur.append(ch)
            i += 1
        elif ch == ")":
            p_depth = max(0, p_depth - 1)
            cur.append(ch)
            i += 1
        elif ch == "[":
            b_depth += 1
            cur.append(ch)
            i += 1
        elif ch == "]":
            if b_depth == 0:
                break
            b_depth -= 1
            cur.append(ch)
            i += 1
        elif ch == "," and p_depth == 0 and b_depth == 0:
            if tok := "".join(cur).strip():
                items.append(tok)
            cur = []
            i += 1
        else:
            cur.append(ch)
            i += 1
    if tail := "".join(cur).strip():
        items.append(tail)
    return items


def _extract_group_keys(expressions: list[str]) -> tuple[str, ...]:
    for expr in expressions:
        m = _GROUP_KEYS_PREFIX_RE.search(expr)
        if m:
            keys: list[str] = []
            for idx, raw_k in enumerate(_split_group_keys_body(expr, m.end()), start=1):
                cleaned = ".".join(part.strip().strip('"') for part in raw_k.split("."))
                keys.append(cleaned.upper() if _DOTTED_GROUP_KEY_RE.fullmatch(cleaned) else f"EXPR_{idx}")
            return tuple(keys)
    return ()


def _lookup_distinct_cap(group_keys: tuple[str, ...], catalog_idx: Mapping[str, dict[str, Any]]) -> int | None:
    if not group_keys or not catalog_idx:
        return None
    col_ndv: dict[str, int] = {}
    for entry in catalog_idx.values():
        for col, ndv in (entry.get("distinct_estimates") or {}).items():
            short_c = col.split(".")[-1].upper()
            col_ndv[short_c] = max(col_ndv.get(short_c, 0), int(ndv))
    prod = 1
    for gk in group_keys:
        short = gk.split(".")[-1].strip('"').upper()
        if short not in col_ndv or col_ndv[short] <= 0:
            return None
        prod *= col_ndv[short]
    return prod


def eval_operator_node(
    op: Mapping[str, Any],
    child_results: list[tuple[Mapping[str, Any], tuple[int, int, int]]],
    catalog_idx: Mapping[str, dict[str, Any]],
    sql_limit: int | None,
) -> tuple[tuple[int, int, int], dict[str, Any]]:
    """Pure single-node transfer function shared by topological DAG propagator and recursive oracle."""
    op_name = str(op.get("operation") or "Unknown")
    exprs = [str(e) for e in (op.get("expressions") or [])]
    meta: dict[str, Any] = {"is_cartesian": False, "spill_risk": False}

    if op_name == "TableScan":
        p_tot = int(op.get("partitionsTotal") or 0)
        p_ass = int(op.get("partitionsAssigned") or 0)
        b_ass = int(op.get("bytesAssigned") or 0)
        objs = [str(o).replace('"', "").strip().upper() for o in (op.get("objects") or []) if str(o).strip()]
        tstat = next((catalog_idx[o] for o in objs if o in catalog_idx), None)
        if tstat and tstat.get("row_count") is not None:
            base = max(0, int(tstat["row_count"]))
            if base == 0 or (p_tot > 0 and p_ass <= 0):
                scanned = 0
            elif p_tot > 0:
                scanned = max(1, round_half_up(base * (min(p_ass, p_tot) / p_tot)))
            else:
                scanned = base
        else:
            scanned = max(1, round_half_up(b_ass / 48.0)) if b_ass > 0 else 0
        frac = 0.0 if p_tot <= 0 else min(1.0, max(0.0, p_ass / p_tot))
        meta.update({"table": objs[0] if objs else "UNKNOWN", "partition_ratio": frac, "scanned_rows": scanned})
        return (1 if scanned > 0 else 0, scanned, scanned), meta

    if op_name in {"Generator", "ValuesClause"}:
        m = _GEN_ROWS_RE.search(" ".join(exprs))
        n = int(m.group(1) or m.group(2)) if m else 1
        return (n, n, n), meta
    if not child_results:
        return (0, 0, 0), meta
    c0_op, (c_min, c_exp, c_max) = child_results[0]

    if op_name == "Filter":
        up = " ".join(exprs).upper()
        if _QUALIFY_RANK_RE.search(up):
            sel = 0.25
        elif "=" in up and not any(t in up for t in (">=", "<=", "!=", "<>", "BETWEEN", "LIKE")):
            sel = 0.10
        else:
            sel = 0.35
        return (0, max(1, round_half_up(c_exp * sel)) if c_exp > 0 else 0, c_max), meta
    if op_name == "JoinFilter":
        return (0, c_exp, c_max), meta
    if "Join" in op_name:
        if len(child_results) < 2:
            return (c_min, c_exp, c_max), meta
        has_key = any(("JOINKEY" in e.upper() or "=" in e) for e in exprs)
        is_cart = op_name == "CartesianJoin" or (op_name in {"InnerJoin", "Join"} and not has_key)
        meta["is_cartesian"] = is_cart
        acc_min, acc_exp, acc_max = c_min, c_exp, c_max
        for _, (r_min, r_exp, r_max) in child_results[1:]:
            hi_e, hi_m, lo_m = max(acc_exp, r_exp), max(acc_max, r_max), min(acc_max, r_max)
            if is_cart:
                acc_min, acc_exp, acc_max = acc_min * r_min, acc_exp * r_exp, acc_max * r_max
            elif op_name == "SemiJoin":
                acc_min, acc_exp = 0, (max(1, round_half_up(acc_exp * 0.5)) if (acc_exp > 0 and r_exp > 0) else 0)
            elif op_name == "AntiJoin":
                acc_min, acc_exp = 0, (max(1, round_half_up(acc_exp * 0.5)) if (acc_exp > 0 and r_exp > 0) else acc_exp)
            elif op_name == "LeftOuterJoin":
                acc_exp, acc_max = (hi_e if r_exp > 0 else acc_exp), max(acc_max, hi_m * min(max(1, lo_m), 4))
            elif op_name == "RightOuterJoin":
                acc_min, acc_exp, acc_max = r_min, (hi_e if acc_exp > 0 else r_exp), max(r_max, hi_m * min(max(1, lo_m), 4))
            elif op_name == "FullOuterJoin":
                acc_min, acc_exp, acc_max = max(acc_min, r_min), acc_exp + r_exp, acc_max + r_max + hi_m * min(max(1, lo_m), 2)
            else:
                acc_min = 0
                acc_exp = hi_e if (acc_exp > 0 and r_exp > 0) else 0
                acc_max = hi_m * min(max(1, lo_m), 4) if (acc_max > 0 and r_max > 0) else 0
        return (acc_min, acc_exp, acc_max), meta

    if op_name == "Aggregate":
        gkeys = _extract_group_keys(exprs)
        meta["group_keys"] = list(gkeys)
        if not gkeys:
            return (1, 1, 1), meta
        if str(c0_op.get("operation")) == "Aggregate" and _extract_group_keys([str(e) for e in (c0_op.get("expressions") or [])]) == gkeys:
            return (c_min, c_exp, c_max), meta
        if c_exp <= 0:
            return (0, 0, 0), meta
        ndv_cap = _lookup_distinct_cap(gkeys, catalog_idx)
        k = len(gkeys)
        if ndv_cap is not None:
            g_cap = min(c_exp, max(1, ndv_cap))
        elif k == 1:
            g_cap = min(c_exp, min(5_000, max(1, round_half_up(c_exp**0.5))))
        elif k == 2:
            g_cap = min(c_exp, min(50_000, max(1, round_half_up(c_exp**0.65))))
        else:
            g_cap = min(c_exp, min(250_000, max(1, round_half_up(c_exp**0.75))))
        return (1, g_cap, min(c_max, g_cap * 4)), meta

    if op_name in {"Limit", "SortWithLimit"}:
        m = _LIMIT_EXPR_RE.search(" ".join(exprs))
        cap = int(m.group(1) or m.group(2)) if m else sql_limit
        return ((min(c_min, cap), min(c_exp, cap), min(c_max, cap)) if cap is not None else (c_min, c_exp, c_max)), meta
    if op_name in {"UnionAll", "Concatenate"}:
        return (sum(iv[0] for _, iv in child_results), sum(iv[1] for _, iv in child_results), sum(iv[2] for _, iv in child_results)), meta
    if op_name in {"Sort", "WindowFunction"}:
        meta["spill_risk"] = c_exp >= 5_000_000
        return (c_min, c_exp, c_max), meta
    if op_name == "Result" and sql_limit is not None:
        return (min(c_min, sql_limit), min(c_exp, sql_limit), min(c_max, sql_limit)), meta
    return (c_min, c_exp, c_max), meta


def propagate_plan_dag(
    raw_plan: Any, catalog: Mapping[str, Any] | None = None, *, sql_limit: int | None = None
) -> dict[str, Any]:
    """Bottom-up topological DAG propagator computing `(min_rows, expected_rows, max_rows)`."""
    norm = normalize_explain_plan(raw_plan)
    gs, ops = norm["GlobalStats"], norm["Operations"]
    catalog_idx = build_catalog_index(catalog)
    by_id = {int(op["id"]): op for op in ops}
    children_of: dict[int, list[int]] = {oid: [] for oid in by_id}
    indegree: dict[int, int] = {oid: 0 for oid in by_id}
    for oid, op in by_id.items():
        for pid in (int(p) for p in (op.get("parentOperators") or []) if int(p) in by_id):
            children_of[pid].append(oid)
            indegree[pid] += 1
    for cids in children_of.values():
        cids.sort()
    queue: deque[int] = deque(sorted(oid for oid, deg in indegree.items() if deg == 0))
    intervals: dict[int, tuple[int, int, int]] = {}
    reports: dict[int, dict[str, Any]] = {}
    while queue:
        oid = queue.popleft()
        op = by_id[oid]
        iv, meta = eval_operator_node(op, [(by_id[c], intervals[c]) for c in children_of[oid]], catalog_idx, sql_limit)
        intervals[oid] = iv
        reports[oid] = {
            "id": oid, "operation": str(op.get("operation") or "Unknown"), "children": children_of[oid],
            "min_rows": iv[0], "expected_rows": iv[1], "max_rows": iv[2], **meta,
        }
        for pid in (int(p) for p in (op.get("parentOperators") or []) if int(p) in by_id):
            indegree[pid] -= 1
            if indegree[pid] == 0:
                queue.append(pid)
    if len(reports) != len(by_id):
        raise SnowguardError("Cycle detected in EXPLAIN operator graph.")
    roots = [oid for oid, op in by_id.items() if not [p for p in (op.get("parentOperators") or []) if int(p) in by_id]]
    root_id = next((oid for oid in roots if by_id[oid].get("operation") == "Result"), min(roots))
    root_iv = intervals[root_id]
    p_tot, p_ass, b_ass = int(gs.get("partitionsTotal") or 0), int(gs.get("partitionsAssigned") or 0), int(gs.get("bytesAssigned") or 0)
    table_scans = [
        {
            "id": oid, "table": reports[oid]["table"],
            "partitions_assigned": int(by_id[oid].get("partitionsAssigned") or 0),
            "partitions_total": int(by_id[oid].get("partitionsTotal") or 0),
            "bytes_assigned": int(by_id[oid].get("bytesAssigned") or 0),
            "partition_ratio": reports[oid]["partition_ratio"], "scanned_rows": reports[oid]["scanned_rows"],
        }
        for oid in sorted(by_id) if by_id[oid].get("operation") == "TableScan"
    ]
    return {
        "global_stats": {"partitions_assigned": p_ass, "partitions_total": p_tot, "bytes_assigned": b_ass, "partition_ratio": 0.0 if p_tot <= 0 else min(1.0, max(0.0, p_ass / p_tot))},
        "root_id": root_id,
        "result_rows": {"min_rows": root_iv[0], "expected_rows": root_iv[1], "max_rows": root_iv[2]},
        "input_rows_scanned": sum(t["scanned_rows"] for t in table_scans),
        "has_cartesian": any(n["is_cartesian"] for n in reports.values()),
        "has_spill_risk": any(n["spill_risk"] for n in reports.values()),
        "has_aggregate": any(by_id[oid].get("operation") == "Aggregate" for oid in by_id),
        "has_limit": (sql_limit is not None) or any(by_id[oid].get("operation") in {"Limit", "SortWithLimit"} for oid in by_id),
        "table_scans": table_scans,
        "operators": [reports[oid] for oid in sorted(reports)],
    }


def oracle_evaluate_plan(
    raw_plan: Any, catalog: Mapping[str, Any] | None = None, *, sql_limit: int | None = None
) -> tuple[int, int, int]:
    """Plain top-down recursive reference-oracle DAG evaluator (zero topological state)."""
    norm = normalize_explain_plan(raw_plan)
    by_id = {int(op["id"]): op for op in norm["Operations"]}
    catalog_idx = build_catalog_index(catalog)

    def eval_rec(oid: int, active: frozenset[int]) -> tuple[int, int, int]:
        if oid in active:
            raise SnowguardError("Cycle detected in EXPLAIN operator graph.")
        nxt = active | {oid}
        cids = sorted(cid for cid, op in by_id.items() if oid in [int(p) for p in (op.get("parentOperators") or [])])
        iv, _ = eval_operator_node(by_id[oid], [(by_id[cid], eval_rec(cid, nxt)) for cid in cids], catalog_idx, sql_limit)
        return iv

    roots = [oid for oid, op in by_id.items() if not [p for p in (op.get("parentOperators") or []) if int(p) in by_id]]
    root_id = next((oid for oid in roots if by_id[oid].get("operation") == "Result"), min(roots))
    return eval_rec(root_id, frozenset())
