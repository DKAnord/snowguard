"""Tests for GuardedSnowflakeClient across DuckDB, SQLite, Parquet & mocked live driver."""

from __future__ import annotations

import json
import sys
import types
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from snowguard.client import GuardedSnowflakeClient
from snowguard.config import ConnectionProfile, GuardPolicy
from snowguard.errors import SnowguardPolicyError, SnowguardSecurityError
from snowguard.twin import read_parquet_snapshot, write_parquet_snapshot


def test_local_duckdb_query_redaction_alias_arrow_audit_and_truncation(tmp_path: Path) -> None:
    audit_path = tmp_path / "audit.jsonl"
    policy = GuardPolicy(max_rows=2, redact_pii=True, audit_log_path=audit_path)
    with GuardedSnowflakeClient(twin=True, policy=policy) as client:
        assert client.backend_name.startswith("twin:")
        tables = client.list_objects("tables")
        assert {"CUSTOMERS", "ORDERS", "STG_ORDER_EVENTS"}.issubset(set(tables))
        assert "TEMP" not in client.list_objects("databases")
        assert "INFORMATION_SCHEMA" not in client.list_objects("schemas")

        with pytest.raises(SnowguardPolicyError, match="Invalid database identifier"):
            client.list_objects("schemas", database="DB; DROP TABLE X")
        with pytest.raises(SnowguardPolicyError, match="excluded database"):
            client.describe_table("SNOWFLAKE.ACCOUNT_USAGE.USERS")

        cols = client.describe_table("CUSTOMERS")
        by_name = {c["name"]: c for c in cols}
        assert by_name["CONTACT_EMAIL"]["pii_redacted"] is True
        assert by_name["PHONE_NUMBER"]["pii_redacted"] is True
        assert by_name["ACCOUNT_IBAN"]["pii_redacted"] is True
        assert by_name["CUSTOMER_NAME"]["pii_redacted"] is False

        res = client.query(
            "SELECT CUSTOMER_ID, PHONE_NUMBER AS P, UPPER(CONTACT_EMAIL) AS E_ALIAS, NOTES FROM CUSTOMERS"
        )
        assert res.row_count == 2
        assert res.executed_sql.endswith("LIMIT 2")
        assert res.rows[0]["P"] == "[REDACTED_PII]"
        assert res.rows[0]["E_ALIAS"] == "[REDACTED_PII]"
        assert "alice@example.invalid" not in res.rows[0]["NOTES"]
        assert "+1-555-010-1001" not in res.rows[0]["NOTES"]
        assert "| CUSTOMER_ID |" in res.to_markdown_table()
        assert res.to_arrow().num_rows == 2

    audit_lines = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    assert len(audit_lines) == 1
    assert audit_lines[0]["row_count"] == 2
    assert "CONTACT_EMAIL" not in json.dumps(audit_lines[0])  # metadata-only (SQL hashed)

    with GuardedSnowflakeClient(
        twin=True, policy=GuardPolicy(max_rows=100, max_result_bytes=80)
    ) as client:
        res_b = client.query("SELECT ORDER_ID, REGION, AMOUNT FROM ORDERS")
        assert res_b.truncated is True
        assert res_b.row_count < 12


def test_local_sqlite_fallback_and_csv_mount(tmp_path: Path) -> None:
    sample_csv = tmp_path / "rates.csv"
    sample_csv.write_text("RATE_ID,RATE_USD\nR1,1200\nR2,1450\n", encoding="utf-8")
    with GuardedSnowflakeClient(twin=tmp_path, prefer_sqlite_twin=True) as client:
        assert client.backend_name == "twin:sqlite"
        assert "RATES" in client.list_objects("tables")
        res = client.query("SELECT RATE_ID, RATE_USD FROM RATES ORDER BY RATE_ID")
        assert res.row_count == 2
        assert res.rows[0]["RATE_ID"] == "R1"


def test_parquet_directory_mount_roundtrip(tmp_path: Path) -> None:
    pq_path = tmp_path / "orders_snap.parquet"
    write_parquet_snapshot(
        [{"ORDER_ID": "P1", "AMOUNT": 99.5}, {"ORDER_ID": "P2", "AMOUNT": 150.0}],
        pq_path,
    )
    assert len(read_parquet_snapshot(pq_path)) == 2

    with GuardedSnowflakeClient(twin=tmp_path) as client:
        assert "ORDERS_SNAP" in client.list_objects("tables")
        res = client.query("SELECT ORDER_ID, AMOUNT FROM ORDERS_SNAP ORDER BY ORDER_ID")
        assert res.row_count == 2
        assert res.rows[1]["AMOUNT"] == 150.0


def test_live_client_cve_floor_session_params_and_show_columns_pack() -> None:
    profile = ConnectionProfile(
        name="readonly",
        account="org-acct",
        user="analyst@example.invalid",
        role="ANALYST_RO",
    )
    with (
        patch("snowguard.cve_tls._installed_package_version", return_value="4.7.0"),
        GuardedSnowflakeClient(profile=profile) as client,
        pytest.raises(SnowguardSecurityError, match="CVE-2026-15925"),
    ):
        client.query("SELECT ORDER_ID FROM ORDERS")

    fake_arrow = MagicMock()
    fake_arrow.column_names = ["ORDER_ID", "AMOUNT"]
    fake_arrow.to_pylist.return_value = [{"ORDER_ID": "ORD-1", "AMOUNT": 42.0}]

    fake_cols_arrow = MagicMock()
    fake_cols_arrow.column_names = ["table_name", "column_name", "data_type"]
    fake_cols_arrow.to_pylist.return_value = [
        {"table_name": "ORDERS", "column_name": "ORDER_ID", "data_type": "VARCHAR"},
        {"table_name": "CUSTOMERS", "column_name": "CONTACT_EMAIL", "data_type": "VARCHAR"},
    ]

    fake_cur = MagicMock()
    fake_cur.fetch_arrow_all.side_effect = [fake_arrow, fake_cols_arrow]
    fake_conn = MagicMock()
    fake_conn.cursor.return_value = fake_cur
    fake_connector = types.SimpleNamespace(connect=MagicMock(return_value=fake_conn))
    fake_sf_pkg = types.ModuleType("snowflake")
    fake_sf_pkg.connector = fake_connector  # type: ignore[attr-defined]

    with (
        patch("snowguard.cve_tls._installed_package_version", return_value="4.8.1"),
        patch("snowguard.cve_tls.verify_package_floor", return_value=None),
        patch("snowguard.client.configure_corporate_tls", return_value=(True, "ok")) as mock_tls,
        patch.dict(sys.modules, {"snowflake": fake_sf_pkg, "snowflake.connector": fake_connector}),
        GuardedSnowflakeClient(profile=profile) as client,
    ):
        res = client.query("SELECT ORDER_ID, AMOUNT FROM ORDERS")
        pack = client.schema_pack(database="ANALYTICS", schema="PUBLIC")

    mock_tls.assert_called_once()
    conn_kwargs = fake_connector.connect.call_args.kwargs
    assert conn_kwargs["session_parameters"]["STATEMENT_TIMEOUT_IN_SECONDS"] == 30
    assert conn_kwargs["session_parameters"]["ABORT_DETACHED_QUERY"] is True
    assert conn_kwargs["session_parameters"]["QUERY_TAG"] == "snowguard:readonly"
    assert res.row_count == 1
    assert pack["table_count"] == 2
    assert "[PII]" in pack["markdown"]
    # Single SHOW COLUMNS call instead of SHOW TABLES + N DESCRIBE calls.
    assert fake_cur.execute.call_count == 2
    assert "SHOW COLUMNS IN SCHEMA ANALYTICS.PUBLIC" in fake_cur.execute.call_args_list[1].args[0]
