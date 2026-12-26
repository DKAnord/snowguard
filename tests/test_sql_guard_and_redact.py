"""Tests for SQL policy engine, comment/stacking immunity, SG001-SG006, redaction & CSV safety."""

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
    neutralize_csv_cell,
    redact_rows,
    rows_to_safe_csv,
)
from snowguard.sql_guard import analyze_sql, enforce_sql_policy


def test_read_only_policy_and_auto_limit() -> None:
    policy = GuardPolicy(read_only=True, max_rows=25)
    assert enforce_sql_policy("SELECT ORDER_ID FROM FACT_ORDERS;", policy) == (
        "SELECT ORDER_ID FROM FACT_ORDERS LIMIT 25"
    )
    # Already has LIMIT -> unchanged
    assert enforce_sql_policy("SELECT ORDER_ID FROM FACT_ORDERS LIMIT 5", policy) == (
        "SELECT ORDER_ID FROM FACT_ORDERS LIMIT 5"
    )
    # Comments containing dangerous words do not trigger false denials, and trailing comments
    # cannot comment out the appended LIMIT clause.
    safe_commented = "/* DROP TABLE FAKE; */ SELECT ORDER_ID FROM FACT_ORDERS -- DELETE FROM x"
    assert enforce_sql_policy(safe_commented, policy) == (
        "/* DROP TABLE FAKE; */ SELECT ORDER_ID FROM FACT_ORDERS LIMIT 25"
    )
    assert enforce_sql_policy("SELECT ORDER_ID FROM FACT_ORDERS; -- trailing note", policy) == (
        "SELECT ORDER_ID FROM FACT_ORDERS LIMIT 25"
    )
    assert enforce_sql_policy("SELECT ORDER_ID FROM FACT_ORDERS // slash note", policy) == (
        "SELECT ORDER_ID FROM FACT_ORDERS LIMIT 25"
    )
    # String literal containing DROP does not trigger false denial
    safe_literal = "SELECT 'DROP TABLE X' AS LABEL FROM FACT_ORDERS"
    assert enforce_sql_policy(safe_literal, policy).endswith("LIMIT 25")
    # Legitimate backslash-escaped strings pass
    assert enforce_sql_policy("SELECT 'O\\'Brien' FROM DIM_CUSTOMERS", policy).endswith("LIMIT 25")
    assert enforce_sql_policy("SELECT 'C:\\\\temp\\\\file' FROM DIM_CUSTOMERS", policy).endswith("LIMIT 25")
    assert enforce_sql_policy(
        "SELECT 'can\\'t update' FROM DIM_CUSTOMERS", policy, backslash_escapes=True
    ).endswith("LIMIT 25")


def test_backslash_escape_polyglot_stacking_blocked_and_sg001_preserved() -> None:
    policy = GuardPolicy(read_only=True)
    for polyglot in (
        "SELECT 'a\\''; DROP TABLE FACT_ORDERS -- '",
        "SELECT 'a\\'; DROP TABLE FACT_ORDERS -- '",
        "SELECT 'a\\\\\\''; DROP TABLE FACT_ORDERS -- '",
    ):
        with pytest.raises(SnowguardPolicyError):
            enforce_sql_policy(polyglot, policy)

    findings = analyze_sql("SELECT 'don\\'t' FROM FACT_ORDERS WHERE YEAR(ORDER_DATE) = 2026")
    assert {f.rule_id for f in findings} >= {"SG001"}


@pytest.mark.parametrize(
    "blocked_sql",
    [
        "",
        "-- comment only",
        "SELECT 1; SELECT 2",
        "SELECT 1; DROP TABLE FACT_ORDERS",
        "WITH d AS (DELETE FROM FACT_ORDERS WHERE 1=1 RETURNING *) SELECT * FROM d",
        "INSERT INTO FACT_ORDERS VALUES ('a')",
        "UPDATE FACT_ORDERS SET UNITS = 0 WHERE ORDER_ID = 'ORD-1001'",
        "DROP TABLE FACT_ORDERS",
        "TRUNCATE TABLE FACT_ORDERS",
        "GRANT OWNERSHIP ON TABLE FACT_ORDERS TO ROLE PUBLIC",
        "REVOKE SELECT ON TABLE FACT_ORDERS FROM ROLE PUBLIC",
        "PUT file:///tmp/a.csv @my_stage",
        "ALTER ACCOUNT SET TIMEZONE = 'UTC'",
        "ALTER USER alice SET DISABLED = TRUE",
    ],
)
def test_enforce_sql_policy_blocks_unsafe_statements_in_read_only(blocked_sql: str) -> None:
    with pytest.raises(SnowguardPolicyError):
        enforce_sql_policy(blocked_sql, GuardPolicy(read_only=True))


def test_allow_write_still_blocks_catastrophic_and_unfiltered_mutations() -> None:
    write_policy = GuardPolicy(read_only=False, allow_write=True, max_rows=50)
    with pytest.raises(SnowguardPolicyError, match="without a top-level WHERE"):
        enforce_sql_policy("DELETE FROM FACT_ORDERS", write_policy)
    with pytest.raises(SnowguardPolicyError, match="without a top-level WHERE"):
        enforce_sql_policy("UPDATE FACT_ORDERS SET UNITS = 1", write_policy)
    with pytest.raises(SnowguardPolicyError, match="catastrophic"):
        enforce_sql_policy("DROP TABLE FACT_ORDERS", write_policy)
    with pytest.raises(SnowguardPolicyError, match="catastrophic"):
        enforce_sql_policy("TRUNCATE TABLE FACT_ORDERS", write_policy)

    assert enforce_sql_policy("DELETE FROM FACT_ORDERS WHERE ORDER_ID = 'X'", write_policy) == (
        "DELETE FROM FACT_ORDERS WHERE ORDER_ID = 'X'"
    )


def test_block_select_star_policy() -> None:
    with pytest.raises(SnowguardPolicyError, match="SELECT \\*"):
        enforce_sql_policy(
            "SELECT * FROM FACT_ORDERS",
            GuardPolicy(block_select_star=True),
        )


def test_analyze_sql_catches_sg001_through_sg006() -> None:
    sql = (
        "SELECT * FROM FACT_ORDERS f "
        "JOIN STG_SHIPMENTS s ON f.ORDER_ID = s.ORDER_ID "
        "WHERE YEAR(f.ORDER_DATE) = 2026 "
        "AND f.CUSTOMER_ID NOT IN (SELECT CUSTOMER_ID FROM DIM_CUSTOMERS) "
        "UNION "
        "SELECT * FROM FACT_ORDERS f2 "
        "WHERE COUNT(DISTINCT f2.ORDER_ID) > 0"
    )
    rules = {f.rule_id for f in analyze_sql(sql)}
    assert {"SG001", "SG002", "SG003", "SG004", "SG005", "SG006"}.issubset(rules)


def test_analyze_sql_allows_clean_qualify_dedup_query() -> None:
    clean_sql = (
        "WITH s AS ("
        "  SELECT ORDER_ID, ROUTE_REGIME FROM STG_SHIPMENTS "
        "  QUALIFY ROW_NUMBER() OVER (PARTITION BY ORDER_ID ORDER BY UPDATED_AT DESC) = 1"
        ") "
        "SELECT f.ORDER_ID, s.ROUTE_REGIME "
        "FROM FACT_ORDERS f "
        "JOIN s ON f.ORDER_ID = s.ORDER_ID "
        "WHERE f.ORDER_DATE >= '2026-01-01' AND f.ORDER_DATE < '2027-01-01'"
    )
    assert analyze_sql(clean_sql) == []


def test_redaction_strict_json_and_cwe1236_csv_neutralization() -> None:
    cols = ["CUSTOMER_ID", "CONTACT_EMAIL", "ACCOUNT_IBAN", "NOTES", "SCORE"]
    rows = [
        {
            "CUSTOMER_ID": "C1",
            "CONTACT_EMAIL": "alice@example.invalid",
            "ACCOUNT_IBAN": "DK0000000000000001",
            "NOTES": "Reach bob@example.invalid or GB00TEST00000000000004",
            "SCORE": math.nan,
        },
        {
            "CUSTOMER_ID": "=CMD|' /C calc'!A0",
            "CONTACT_EMAIL": None,
            "ACCOUNT_IBAN": "SE0000000000000000000003",
            "NOTES": "+SUM(1,2)",
            "SCORE": Decimal("12.5"),
        },
    ]
    redacted, pii_cols = redact_rows(cols, rows, enabled=True)
    assert set(pii_cols) == {"CONTACT_EMAIL", "ACCOUNT_IBAN"}
    assert redacted[0]["CONTACT_EMAIL"] == REDACTED_MARKER
    assert redacted[0]["ACCOUNT_IBAN"] == REDACTED_MARKER
    assert "bob@example.invalid" not in redacted[0]["NOTES"]
    assert "GB00TEST00000000000004" not in redacted[0]["NOTES"]
    assert redacted[0]["SCORE"] is None
    assert redacted[1]["CONTACT_EMAIL"] is None
    assert redacted[1]["SCORE"] == 12.5

    encoded = dumps_strict_json(redacted)
    assert json.loads(encoded)[0]["SCORE"] is None

    assert neutralize_csv_cell("=1+1") == "'=1+1"
    assert neutralize_csv_cell("-2") == "'-2"
    assert neutralize_csv_cell("@SUM") == "'@SUM"
    safe_csv = rows_to_safe_csv(cols, redacted)
    assert "'=CMD" in safe_csv
    assert "'+SUM(1,2)" in safe_csv
