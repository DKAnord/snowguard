"""Tests for SQL policy engine, object exclusions, SG001-SG006, PII tainting & CSV safety."""

from __future__ import annotations

import json
import math
from decimal import Decimal

import pytest

from snowguard.config import GuardPolicy
from snowguard.errors import SnowguardPolicyError
from snowguard.redact import (
    REDACTED_MARKER,
    dumps_strict_json,
    find_pii_tainted_projections,
    neutralize_csv_cell,
    redact_rows,
    rows_to_safe_csv,
)
from snowguard.sql_guard import analyze_sql, enforce_sql_policy


def test_read_only_policy_auto_limit_and_json_get_function() -> None:
    policy = GuardPolicy(read_only=True, max_rows=25)
    assert enforce_sql_policy("SELECT ORDER_ID FROM ORDERS;", policy) == (
        "SELECT ORDER_ID FROM ORDERS LIMIT 25"
    )
    assert enforce_sql_policy("SELECT ORDER_ID FROM ORDERS LIMIT 5", policy) == (
        "SELECT ORDER_ID FROM ORDERS LIMIT 5"
    )
    safe_commented = "/* DROP TABLE FAKE; */ SELECT ORDER_ID FROM ORDERS -- DELETE FROM x"
    assert enforce_sql_policy(safe_commented, policy).endswith("LIMIT 25")
    safe_literal = "SELECT 'DROP TABLE X' AS LABEL FROM ORDERS"
    assert enforce_sql_policy(safe_literal, policy).endswith("LIMIT 25")
    # Semi-structured GET(variant, key) function is allowed; stage GET is blocked below.
    assert enforce_sql_policy("SELECT GET(PAYLOAD, 'status') FROM ORDERS", policy).endswith(
        "LIMIT 25"
    )


@pytest.mark.parametrize(
    "blocked_sql",
    [
        "",
        "-- comment only",
        "SELECT 1; SELECT 2",
        "SELECT 1; DROP TABLE ORDERS",
        "WITH d AS (DELETE FROM ORDERS WHERE 1=1 RETURNING *) SELECT * FROM d",
        "INSERT INTO ORDERS VALUES ('a')",
        "UPDATE ORDERS SET QUANTITY = 0 WHERE ORDER_ID = 'ORD-1001'",
        "DROP TABLE ORDERS",
        "TRUNCATE TABLE ORDERS",
        "GRANT OWNERSHIP ON TABLE ORDERS TO ROLE PUBLIC",
        "REVOKE SELECT ON TABLE ORDERS FROM ROLE PUBLIC",
        "PUT file:///tmp/a.csv @my_stage",
        "GET @my_stage file:///tmp/",
        "ALTER ACCOUNT SET TIMEZONE = 'UTC'",
        "ALTER USER alice SET DISABLED = TRUE",
        "SELECT * FROM SNOWFLAKE.ACCOUNT_USAGE.USERS",
        "SELECT * FROM ANALYTICS.INFORMATION_SCHEMA.TABLES",
    ],
)
def test_enforce_sql_policy_blocks_unsafe_and_excluded_statements(blocked_sql: str) -> None:
    with pytest.raises(SnowguardPolicyError):
        enforce_sql_policy(blocked_sql, GuardPolicy(read_only=True))


def test_allow_write_still_blocks_catastrophic_and_unfiltered_mutations() -> None:
    write_policy = GuardPolicy(read_only=False, allow_write=True, max_rows=50)
    with pytest.raises(SnowguardPolicyError, match="without a top-level WHERE"):
        enforce_sql_policy("DELETE FROM ORDERS", write_policy)
    with pytest.raises(SnowguardPolicyError, match="without a top-level WHERE"):
        enforce_sql_policy("UPDATE ORDERS SET QUANTITY = 1", write_policy)
    with pytest.raises(SnowguardPolicyError, match="catastrophic"):
        enforce_sql_policy("DROP TABLE ORDERS", write_policy)
    with pytest.raises(SnowguardPolicyError, match="catastrophic"):
        enforce_sql_policy("TRUNCATE TABLE ORDERS", write_policy)

    assert enforce_sql_policy("DELETE FROM ORDERS WHERE ORDER_ID = 'X'", write_policy) == (
        "DELETE FROM ORDERS WHERE ORDER_ID = 'X'"
    )


def test_block_select_star_policy() -> None:
    with pytest.raises(SnowguardPolicyError, match="SELECT \\*"):
        enforce_sql_policy("SELECT * FROM ORDERS", GuardPolicy(block_select_star=True))


def test_analyze_sql_catches_sg001_through_sg006() -> None:
    sql = (
        "SELECT * FROM ORDERS o "
        "JOIN STG_ORDER_EVENTS s ON o.ORDER_ID = s.ORDER_ID "
        "WHERE YEAR(o.ORDER_DATE) = 2026 "
        "AND o.CUSTOMER_ID NOT IN (SELECT CUSTOMER_ID FROM CUSTOMERS) "
        "UNION "
        "SELECT * FROM ORDERS o2 "
        "WHERE COUNT(DISTINCT o2.ORDER_ID) > 0"
    )
    rules = {f.rule_id for f in analyze_sql(sql)}
    assert {"SG001", "SG002", "SG003", "SG004", "SG005", "SG006"}.issubset(rules)


def test_analyze_sql_allows_clean_qualify_dedup_query() -> None:
    clean_sql = (
        "WITH s AS ("
        "  SELECT ORDER_ID, STATUS FROM STG_ORDER_EVENTS "
        "  QUALIFY ROW_NUMBER() OVER (PARTITION BY ORDER_ID ORDER BY UPDATED_AT DESC) = 1"
        ") "
        "SELECT o.ORDER_ID, s.STATUS "
        "FROM ORDERS o "
        "JOIN s ON o.ORDER_ID = s.ORDER_ID "
        "WHERE o.ORDER_DATE >= '2026-01-01' AND o.ORDER_DATE < '2027-01-01'"
    )
    assert analyze_sql(clean_sql) == []


def test_pii_alias_tainting_value_scrubbing_strict_json_and_csv() -> None:
    sql = (
        "WITH c AS (SELECT CUSTOMER_ID, PHONE_NUMBER AS PH FROM CUSTOMERS) "
        "SELECT CUSTOMER_ID, PH AS P, UPPER(CONTACT_EMAIL) AS E_ALIAS FROM c"
    )
    t_idx, t_alias = find_pii_tainted_projections(sql)
    assert {1, 2}.issubset(t_idx)
    assert {"P", "E_ALIAS"}.issubset(t_alias)

    cols = ["CUSTOMER_ID", "P", "E_ALIAS", "NOTES", "SCORE"]
    rows = [
        {
            "CUSTOMER_ID": "C1",
            "P": "hidden-value",
            "E_ALIAS": "encoded-value",
            "NOTES": "bob@example.invalid +1-555-010-1001 123-45-6789 010203-1234 GB00TEST00000000000004",
            "SCORE": math.nan,
        },
        {
            "CUSTOMER_ID": "=CMD|' /C calc'!A0",
            "P": None,
            "E_ALIAS": "abc",
            "NOTES": "+SUM(1,2)",
            "SCORE": Decimal("12.5"),
        },
    ]
    redacted, pii_cols = redact_rows(
        cols, rows, enabled=True, tainted_indices=t_idx, tainted_aliases=t_alias
    )
    assert set(pii_cols) == {"P", "E_ALIAS"}
    assert redacted[0]["P"] == REDACTED_MARKER
    assert redacted[0]["E_ALIAS"] == REDACTED_MARKER
    for secret in ("bob@example.invalid", "+1-555-010-1001", "123-45-6789", "010203-1234", "GB00TEST00000000000004"):
        assert secret not in redacted[0]["NOTES"]
    assert redacted[0]["SCORE"] is None
    assert redacted[1]["P"] is None
    assert redacted[1]["SCORE"] == 12.5

    assert json.loads(dumps_strict_json(redacted))[0]["SCORE"] is None
    assert neutralize_csv_cell("=1+1") == "'=1+1"
    assert neutralize_csv_cell("-2") == "'-2"
    assert neutralize_csv_cell("@SUM") == "'@SUM"
    safe_csv = rows_to_safe_csv(cols, redacted)
    assert "'=CMD" in safe_csv
    assert "'+SUM(1,2)" in safe_csv
