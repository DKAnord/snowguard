"""Regression tests for live Snowflake engine parity findings."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from snowguard.config import ConnectionProfile, GuardPolicy
from snowguard.errors import SnowguardSecurityError
from snowguard.inspector import _parse_show_columns_data_type
from snowguard.redact import REDACTED_MARKER, find_pii_tainted_projections, redact_rows
from snowguard.semantic import list_objects_impl
from snowguard.session import (
    connect_and_verify_live,
    translate_qmark_to_pyformat,
    verify_live_session_sql,
)


def test_verify_live_session_matches_org_account_name_when_locator_differs() -> None:
    """Modern `<org>-<account_name>` profiles differ from legacy `CURRENT_ACCOUNT()` locator."""
    prof = ConnectionProfile(
        name="ro",
        account="acmeorg-trial01",
        user="SNOWGUARD_SVC",
        role="SNOWGUARD_RO",
        warehouse="COMPUTE_WH",
    )
    conn = MagicMock()
    cur = MagicMock()
    cur.fetchone.return_value = (
        "XY12345",
        "SNOWGUARD_SVC",
        "SNOWGUARD_RO",
        "COMPUTE_WH",
        '{"roles":"","value":""}',
        "ACMEORG",
        "TRIAL01",
    )
    conn.cursor.return_value = cur

    info = verify_live_session_sql(conn, prof)
    assert info["user"] == "SNOWGUARD_SVC"
    assert info["role"] == "SNOWGUARD_RO"

    bad_prof = ConnectionProfile(
        name="ro",
        account="otherorg-other01",
        user="SNOWGUARD_SVC",
        role="SNOWGUARD_RO",
    )
    with pytest.raises(SnowguardSecurityError, match="does not match configured"):
        verify_live_session_sql(conn, bad_prof)


def test_arrow_number_to_decimal_and_pat_trailing_newline_strip(tmp_path: Path) -> None:
    tok = tmp_path / "pat.token"
    tok.write_text("synthetic-pat-jwt\n", encoding="utf-8")
    prof = ConnectionProfile(
        name="pat",
        account="acmeorg-trial01",
        user="SNOWGUARD_SVC",
        authenticator="PROGRAMMATIC_ACCESS_TOKEN",
        token_file_path=tok,
        verify_session=False,
        inject_os_truststore=False,
    )
    assert prof.to_connect_params()["arrow_number_to_decimal"] is True

    fake_sf = MagicMock()
    with (
        patch("snowguard.session.verify_connector_cve_2026_15925", return_value="4.8.1"),
        patch.dict("sys.modules", {"snowflake": MagicMock(connector=fake_sf), "snowflake.connector": fake_sf}),
    ):
        connect_and_verify_live(prof, tls_configurator=lambda: (True, "ok"))
    call_kwargs = fake_sf.connect.call_args.kwargs
    assert call_kwargs["token"] == "synthetic-pat-jwt"
    assert "token_file_path" not in call_kwargs


def test_parse_show_columns_json_data_types() -> None:
    assert _parse_show_columns_data_type(
        '{"type":"TEXT","length":16777216,"byteLength":67108864,"nullable":true,"fixed":false}'
    ) == ("TEXT", True)
    assert _parse_show_columns_data_type(
        '{"type":"FIXED","precision":12,"scale":2,"nullable":false}'
    ) == ("NUMBER(12,2)", False)
    assert _parse_show_columns_data_type(
        '{"type":"FIXED","precision":38,"scale":0,"nullable":true}'
    ) == ("NUMBER", True)
    assert _parse_show_columns_data_type("VARCHAR(100)") == ("VARCHAR(100)", True)


@pytest.mark.parametrize(
    ("sql", "idx", "alias"),
    [
        ("SELECT f.value::string AS V FROM C, LATERAL FLATTEN(input => ARRAY_CONSTRUCT(PHONE_NUMBER)) f", {0}, "V"),
        ("SELECT value FROM C, LATERAL FLATTEN(input => ARRAY_CONSTRUCT(PHONE_NUMBER))", {0}, "VALUE"),
        ("SELECT t.ID, s.value AS W FROM C t, TABLE(SPLIT_TO_TABLE(t.CONTACT_EMAIL, '@')) AS s", {1}, "W"),
        ("WITH c AS (SELECT CONTACT_EMAIL AS e FROM CUSTOMERS) SELECT e FROM c", {0}, "E"),
        ("SELECT CUSTOMER_NAME || ' <' || CONTACT_EMAIL || '>' AS LABEL FROM CUSTOMERS", {0}, "LABEL"),
        ("SELECT SEGMENT AS S FROM CUSTOMERS UNION ALL SELECT CONTACT_EMAIL FROM CUSTOMERS", {0}, "CONTACT_EMAIL"),
        ("SELECT PARSE_JSON('{\"m\":\"' || CONTACT_EMAIL || '\"}') AS J FROM CUSTOMERS", {0}, "J"),
    ],
)
def test_live_taint_propagation_including_flatten_aliases(sql: str, idx: set[int], alias: str) -> None:
    """Live finding: `LATERAL FLATTEN(input => ARRAY_CONSTRUCT(PHONE_NUMBER)) f` leaked `f.value` taint."""
    t_idx, t_alias = find_pii_tainted_projections(sql)
    assert t_idx == idx
    assert alias in t_alias


def test_flatten_over_non_pii_stays_untainted_and_redacts_live_shape() -> None:
    assert find_pii_tainted_projections(
        "SELECT f.value AS V FROM C, LATERAL FLATTEN(input => ARRAY_CONSTRUCT(SEGMENT)) f"
    ) == (set(), set())
    sql = "SELECT f.value::string AS V FROM C, LATERAL FLATTEN(input => ARRAY_CONSTRUCT(PHONE_NUMBER)) f"
    t_idx, t_alias = find_pii_tainted_projections(sql)
    rows, cols = redact_rows(["V"], [{"V": "ext. 4411"}], tainted_indices=t_idx, tainted_aliases=t_alias)
    assert cols == ["V"] and rows == [{"V": REDACTED_MARKER}]


def test_qmark_translation_with_like_percent_comments_and_quoted_qmarks() -> None:
    sql = "SELECT ? AS P, '50%?' AS PCT /* 100%? */ FROM C -- 100%?\nWHERE N LIKE '%NORD%' AND ID = ?"
    out, count = translate_qmark_to_pyformat(sql)
    assert count == 2
    assert out == (
        "SELECT %s AS P, '50%%?' AS PCT /* 100%%? */ FROM C -- 100%%?\nWHERE N LIKE '%%NORD%%' AND ID = %s"
    )
    assert out % ("a", "b") == sql.replace("?", "a", 1).replace("ID = ?", "ID = b")


def test_semantic_views_listing_uses_terse_name_column() -> None:
    """Live: `SHOW TERSE SEMANTIC VIEWS` returns created_on/name/kind/database_name/schema_name."""
    client = MagicMock()
    client._twin = None
    client._profile = None
    client.policy = GuardPolicy()
    client.query.return_value.rows = [
        {"created_on": "2026-12-26", "name": "SALES_SV", "kind": "SEMANTIC_VIEW",
         "database_name": "DEMO_DB", "schema_name": "TRIAL"},
    ]
    assert list_objects_impl(client, "semantic_views", database="DEMO_DB", schema="TRIAL") == ["SALES_SV"]
    sent_sql = client.query.call_args.args[0]
    assert sent_sql == "SHOW TERSE SEMANTIC VIEWS IN SCHEMA DEMO_DB.TRIAL"
