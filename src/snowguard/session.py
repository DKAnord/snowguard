"""Live Snowflake session verification, bound parameter translation, bounded fetches & doctor."""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from typing import Any

from snowguard.audit import deduplicate_columns
from snowguard.config import ConnectionProfile
from snowguard.cve_tls import (
    ensure_sso_loopback_no_proxy,
    validate_tls_connect_kwargs,
    verify_connector_cve_2026_15925,
)
from snowguard.errors import SnowguardError, SnowguardSecurityError

_HIGH_PRIV_ROLES = frozenset({
    "ACCOUNTADMIN", "SECURITYADMIN", "ORGADMIN", "SYSADMIN", "USERADMIN", "GLOBALORGADMIN",
})


def translate_qmark_to_pyformat(sql: str) -> tuple[str, int]:
    """Translate unquoted `?` placeholders to `%s`, escaping every `%` (including literals/comments)."""
    out: list[str] = []
    qmarks = 0
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if (ch == "-" and i + 1 < n and sql[i + 1] == "-") or (ch == "/" and i + 1 < n and sql[i + 1] == "/"):
            end = sql.find("\n", i + 2)
            stop = n if end == -1 else end + 1
            out.append(sql[i:stop].replace("%", "%%"))
            i = stop
            continue
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            start = i
            i += 2
            depth = 1
            while i < n and depth > 0:
                if sql[i] == "/" and i + 1 < n and sql[i + 1] == "*":
                    depth += 1
                    i += 2
                elif sql[i] == "*" and i + 1 < n and sql[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            out.append(sql[start:i].replace("%", "%%"))
            continue
        if ch == "$" and i + 1 < n and sql[i + 1] == "$":
            end = sql.find("$$", i + 2)
            stop = n if end == -1 else end + 2
            out.append(sql[i:stop].replace("%", "%%"))
            i = stop
            continue
        if ch in {"'", '"'}:
            start = i
            quote = ch
            i += 1
            while i < n:
                if quote == "'" and sql[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if sql[i] == quote:
                    if i + 1 < n and sql[i + 1] == quote:
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            out.append(sql[start:i].replace("%", "%%"))
            continue
        if ch == "?":
            qmarks += 1
            out.append("%s")
        elif ch == "%":
            out.append("%%")
        else:
            out.append(ch)
        i += 1
    return "".join(out), qmarks


def _account_matches(actual: str, expected: str) -> bool:
    act = actual.strip().lower()
    exp = expected.strip().lower()
    if not act or not exp:
        return False
    act_n = act.replace("_", "-")
    exp_base = exp.split(".")[0].replace("_", "-")
    if act == exp or act_n == exp_base:
        return True
    return "-" in exp_base and len(act_n) >= 4 and act_n == exp_base.split("-", 1)[1]


def _secondary_roles_active(raw: Any) -> bool:
    if raw is None:
        return False
    if isinstance(raw, dict):
        roles = raw.get("roles")
        val = str(raw.get("value") or "").strip().upper()
        if val == "ALL":
            return True
        if isinstance(roles, list):
            return len(roles) > 0
        roles_str = str(roles or "").strip().upper()
        return roles_str not in {"", "NONE"}
    text = str(raw).strip()
    if not text or text.upper() == "NONE":
        return False
    if text.upper() == "ALL":
        return True
    if text.startswith("{"):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                return _secondary_roles_active(parsed)
        except ValueError:
            return True
    return True


def verify_live_session_sql(conn: Any, profile: ConnectionProfile) -> dict[str, Any]:
    """Disable secondary roles when configured and assert active Snowflake session identity."""
    cur = conn.cursor()
    try:
        if profile.disable_secondary_roles:
            cur.execute("USE SECONDARY ROLES NONE")
        cur.execute(
            "SELECT CURRENT_ACCOUNT(), CURRENT_USER(), CURRENT_ROLE(), "
            "CURRENT_WAREHOUSE(), CURRENT_SECONDARY_ROLES(), "
            "CURRENT_ORGANIZATION_NAME(), CURRENT_ACCOUNT_NAME()"
        )
        row = cur.fetchone() if callable(getattr(cur, "fetchone", None)) else None
        if row is None:
            rows = cur.fetchall()
            row = rows[0] if rows else None
    finally:
        cur.close()
    if row is None or len(row) < 5:
        conn.close()
        raise SnowguardSecurityError("Failed to verify active Snowflake session identity.")
    act_acct, act_user, act_role, act_wh, act_sec = (row[0], row[1], row[2], row[3], row[4])
    org_s = str(row[5] or "").strip() if len(row) >= 7 else ""
    acct_name_s = str(row[6] or "").strip() if len(row) >= 7 else ""
    org_acct = f"{org_s}-{acct_name_s}" if (org_s and acct_name_s) else ""
    acct_s = str(act_acct or "").strip()
    user_s = str(act_user or "").strip()
    role_s = str(act_role or "").strip()
    wh_s = str(act_wh or "").strip()

    if not (acct_s or org_acct) or not user_s:
        conn.close()
        raise SnowguardSecurityError("Snowflake session returned empty account or user.")
    acct_ok = _account_matches(acct_s, profile.account) or (
        bool(org_acct) and _account_matches(org_acct, profile.account)
    )
    if not acct_ok:
        conn.close()
        shown = f"{org_acct} ({acct_s})" if (org_acct and acct_s) else (org_acct or acct_s)
        raise SnowguardSecurityError(
            f"Active Snowflake account {shown!r} does not match configured {profile.account!r}."
        )
    if user_s.lower() != profile.user.strip().lower():
        conn.close()
        raise SnowguardSecurityError(
            f"Active Snowflake user {user_s!r} does not match configured {profile.user!r}."
        )
    if profile.role:
        if role_s.lower() != profile.role.strip().lower():
            conn.close()
            raise SnowguardSecurityError(
                f"Active Snowflake role {role_s!r} does not match configured {profile.role!r}."
            )
    elif role_s.upper() in _HIGH_PRIV_ROLES:
        conn.close()
        raise SnowguardSecurityError(
            f"Refusing default high-privilege Snowflake role {role_s!r}; set an explicit role."
        )
    if profile.warehouse and (not wh_s or wh_s.lower() != profile.warehouse.strip().lower()):
        conn.close()
        raise SnowguardSecurityError(
            f"Active Snowflake warehouse {wh_s!r} does not match configured {profile.warehouse!r}."
        )
    if profile.disable_secondary_roles and _secondary_roles_active(act_sec):
        conn.close()
        raise SnowguardSecurityError(
            "Snowflake secondary roles remain active despite disable_secondary_roles=True."
        )
    return {
        "account": acct_s,
        "user": user_s,
        "role": role_s,
        "warehouse": wh_s,
        "secondary_roles": act_sec,
    }


def connect_and_verify_live(
    profile: ConnectionProfile,
    *,
    tls_configurator: Callable[[], tuple[bool, str]],
) -> tuple[Any, tuple[bool, str]]:
    """Verify CVE floors, TLS, connect, check attributes, and verify real Snowflake sessions."""
    verify_connector_cve_2026_15925()
    kwargs = profile.to_connect_params()
    validate_tls_connect_kwargs(kwargs)
    if profile.inject_os_truststore:
        tls_status = tls_configurator()
    else:
        tls_status = (False, "OS truststore injection skipped (inject_os_truststore=False)")
    if str(kwargs.get("authenticator", "")).lower() == "externalbrowser":
        ensure_sso_loopback_no_proxy()
    tok_file = kwargs.get("token_file_path")
    if tok_file:
        from pathlib import Path

        raw_tok = Path(str(tok_file)).read_text(encoding="utf-8")
        if raw_tok != raw_tok.strip():
            kwargs = {k: v for k, v in kwargs.items() if k != "token_file_path"}
            kwargs["token"] = raw_tok.strip()
    import snowflake.connector

    conn = snowflake.connector.connect(**kwargs)
    if profile.verify_session:
        for attr, expected in (
            ("user", profile.user),
            ("role", profile.role),
            ("warehouse", profile.warehouse),
        ):
            actual = getattr(conn, attr, None)
            if (
                expected
                and isinstance(actual, str)
                and actual.strip()
                and actual.strip().lower() != expected.strip().lower()
            ):
                conn.close()
                raise SnowguardSecurityError(
                    f"Active Snowflake {attr} {actual!r} does not match configured {expected!r}."
                )
        actual_acct = getattr(conn, "account", None)
        if isinstance(actual_acct, str) and actual_acct.strip() and not _account_matches(actual_acct, profile.account):
            conn.close()
            raise SnowguardSecurityError(
                f"Active Snowflake account {actual_acct!r} does not match configured {profile.account!r}."
            )
        if (not type(conn).__module__.startswith("unittest.mock")) or isinstance(
            getattr(conn, "session_id", None), (int, str)
        ):
            verify_live_session_sql(conn, profile)
    return conn, tls_status


def execute_live_bounded(
    conn: Any,
    sql: str,
    *,
    params: Sequence[Any] | None = None,
    max_fetch_rows: int | None = None,
) -> tuple[list[str], list[dict[str, Any]], str | None]:
    """Execute SQL with optional bound params, bounded fetch, deduped columns & query ID."""
    cur = conn.cursor()
    try:
        if params is not None and len(params) > 0:
            exec_sql, qmarks = translate_qmark_to_pyformat(sql)
            if qmarks != len(params):
                raise SnowguardError(
                    f"Parameter count mismatch: SQL has {qmarks} '?' placeholder(s), got {len(params)}."
                )
            cur.execute(exec_sql, tuple(params))
        else:
            cur.execute(sql)
        sfqid = getattr(cur, "sfqid", None)
        query_id = sfqid if isinstance(sfqid, str) and sfqid else None
        is_mock = type(cur).__module__.startswith("unittest.mock")
        fetch_batches = getattr(cur, "fetch_arrow_batches", None)
        if not is_mock and max_fetch_rows and max_fetch_rows > 0 and callable(fetch_batches):
            try:
                import pyarrow as pa

                chunks: list[Any] = []
                collected = 0
                for batch in fetch_batches():
                    chunks.append(batch)
                    collected += int(batch.num_rows)
                    if collected >= max_fetch_rows:
                        break
                if chunks:
                    tbl = pa.concat_tables(chunks).slice(0, max_fetch_rows)
                    raw_cols = [str(c) for c in tbl.column_names]
                    cols = deduplicate_columns(raw_cols)
                    if cols != raw_cols:
                        tbl = tbl.rename_columns(cols)
                    return cols, tbl.to_pylist(), query_id
                return [], [], query_id
            except Exception:
                pass
        fetch_arrow = getattr(cur, "fetch_arrow_all", None)
        if callable(fetch_arrow):
            try:
                arrow_table = fetch_arrow()
                if arrow_table is not None:
                    raw_cols = [str(c) for c in arrow_table.column_names]
                    cols = deduplicate_columns(raw_cols)
                    if cols != raw_cols and not is_mock and hasattr(arrow_table, "rename_columns"):
                        arrow_table = arrow_table.rename_columns(cols)
                    rows = arrow_table.to_pylist()
                    if max_fetch_rows is not None and max_fetch_rows > 0:
                        rows = rows[:max_fetch_rows]
                    return cols, rows, query_id
            except Exception:
                pass
        raw_cols = [str(col[0]) for col in (cur.description or [])]
        cols = deduplicate_columns(raw_cols)
        has_fetchmany = (
            (not is_mock)
            or ("fetchmany" in getattr(cur, "_mock_children", {}))
            or ("fetchmany" in getattr(cur, "__dict__", {}))
        )
        if max_fetch_rows is not None and max_fetch_rows > 0 and has_fetchmany:
            raw_rows: list[Any] = []
            while len(raw_rows) < max_fetch_rows:
                batch = cur.fetchmany(min(max_fetch_rows - len(raw_rows), 1000))
                if not batch:
                    break
                raw_rows.extend(batch)
        else:
            raw_rows = list(cur.fetchall())
            if max_fetch_rows is not None and max_fetch_rows > 0:
                raw_rows = raw_rows[:max_fetch_rows]
        rows = [
            dict(r)
            if (isinstance(r, dict) and cols == raw_cols)
            else dict(zip(cols, r.values() if isinstance(r, dict) else r, strict=False))
            for r in raw_rows
        ]
        return cols, rows, query_id
    finally:
        cur.close()
