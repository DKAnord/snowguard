"""Tests for GuardedSnowflakeClient across DuckDB Twin, SQLite fallback, Parquet & mocked live driver."""

from __future__ import annotations

import sys
import types
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from snowguard.client import GuardedSnowflakeClient
from snowguard.config import ConnectionProfile, GuardPolicy
from snowguard.errors import SnowguardPolicyError, SnowguardSecurityError
from snowguard.twin import read_parquet_snapshot, write_parquet_snapshot


def test_twin_duckdb_query_redaction_arrow_and_truncation() -> None:
    policy = GuardPolicy(max_rows=2, redact_pii=True)
    with GuardedSnowflakeClient(twin=True, policy=policy) as client:
        assert client.backend_name.startswith("twin:")
        tables = client.list_objects("tables")
        assert {"DIM_CUSTOMERS", "FACT_ORDERS", "STG_SHIPMENTS"}.issubset(set(tables))
        assert "TEMP" not in client.list_objects("databases")
        assert "INFORMATION_SCHEMA" not in client.list_objects("schemas")

        cols = client.describe_table("DIM_CUSTOMERS")
        by_name = {c["name"]: c for c in cols}
        assert by_name["CONTACT_EMAIL"]["pii_redacted"] is True
        assert by_name["ACCOUNT_IBAN"]["pii_redacted"] is True
        assert by_name["CUSTOMER_NAME"]["pii_redacted"] is False

        res = client.query(
            "SELECT CUSTOMER_ID, CONTACT_EMAIL, ACCOUNT_IBAN, NOTES FROM DIM_CUSTOMERS"
        )
        assert res.row_count == 2
        assert res.executed_sql.endswith("LIMIT 2")
        assert res.rows[0]["CONTACT_EMAIL"] == "[REDACTED_PII]"
        assert "buyer1@example.invalid" not in res.rows[0]["NOTES"]
        assert "| CUSTOMER_ID |" in res.to_markdown_table()

        arrow_tbl = res.to_arrow()
        assert arrow_tbl.num_rows == 2

    # Byte-budget truncation test
    with GuardedSnowflakeClient(
        twin=True, policy=GuardPolicy(max_rows=100, max_result_bytes=80)
    ) as client:
        res_b = client.query("SELECT ORDER_ID, REGION, REVENUE_EUR FROM FACT_ORDERS")
        assert res_b.truncated is True
        assert res_b.row_count < 12


def test_twin_trailing_comment_limit_and_backslash_stacking_guard() -> None:
    with GuardedSnowflakeClient(twin=True, policy=GuardPolicy(max_rows=2)) as client:
        res = client.query("SELECT ORDER_ID FROM FACT_ORDERS -- trailing comment")
        assert res.row_count == 2
        assert res.truncated is False
        assert res.executed_sql == "SELECT ORDER_ID FROM FACT_ORDERS LIMIT 2"

        res_semi = client.query("SELECT ORDER_ID FROM FACT_ORDERS; -- trailing comment")
        assert res_semi.row_count == 2
        assert res_semi.executed_sql == "SELECT ORDER_ID FROM FACT_ORDERS LIMIT 2"

        with pytest.raises(SnowguardPolicyError):
            client.query("SELECT 'a\\'; DROP TABLE FACT_ORDERS -- '")

        still_there = client.query("SELECT ORDER_ID FROM FACT_ORDERS")
        assert still_there.row_count == 2


def test_twin_sqlite_fallback_and_csv_mount(tmp_path: Path) -> None:
    sample_csv = tmp_path / "lane_rates.csv"
    sample_csv.write_text("LANE_ID,RATE_EUR\nL1,1200\nL2,1450\n", encoding="utf-8")
    with GuardedSnowflakeClient(twin=tmp_path, prefer_sqlite_twin=True) as client:
        assert client.backend_name == "twin:sqlite"
        assert "LANE_RATES" in client.list_objects("tables")
        res = client.query("SELECT LANE_ID, RATE_EUR FROM LANE_RATES ORDER BY LANE_ID")
        assert res.row_count == 2
        assert res.rows[0]["LANE_ID"] == "L1"


def test_twin_parquet_directory_mount_roundtrip(tmp_path: Path) -> None:
    pq_path = tmp_path / "orders_snap.parquet"
    write_parquet_snapshot(
        [{"ORDER_ID": "P1", "REVENUE_EUR": 99.5}, {"ORDER_ID": "P2", "REVENUE_EUR": 150.0}],
        pq_path,
    )
    loaded = read_parquet_snapshot(pq_path)
    assert len(loaded) == 2

    with GuardedSnowflakeClient(twin=tmp_path) as client:
        assert "ORDERS_SNAP" in client.list_objects("tables")
        res = client.query("SELECT ORDER_ID, REVENUE_EUR FROM ORDERS_SNAP ORDER BY ORDER_ID")
        assert res.row_count == 2
        assert res.rows[1]["REVENUE_EUR"] == 150.0


def test_live_client_blocks_cve_2026_15925_and_uses_arrow_on_safe_driver() -> None:
    profile = ConnectionProfile(
        name="work_ro",
        account="org-acct",
        user="analyst@example.invalid",
        role="ROLE_RO",
    )
    with (
        patch("snowguard.cve_tls._installed_package_version", return_value="4.7.0"),
        GuardedSnowflakeClient(profile=profile) as client,
        pytest.raises(SnowguardSecurityError, match="CVE-2026-15925"),
    ):
        client.query("SELECT ORDER_ID FROM FACT_ORDERS")

    fake_arrow = MagicMock()
    fake_arrow.column_names = ["ORDER_ID", "REVENUE_EUR"]
    fake_arrow.to_pylist.return_value = [{"ORDER_ID": "ORD-1", "REVENUE_EUR": 42.0}]

    fake_cur = MagicMock()
    fake_cur.fetch_arrow_all.return_value = fake_arrow
    fake_conn = MagicMock()
    fake_conn.cursor.return_value = fake_cur

    fake_connector = types.SimpleNamespace(connect=MagicMock(return_value=fake_conn))
    fake_sf_pkg = types.ModuleType("snowflake")
    fake_sf_pkg.connector = fake_connector  # type: ignore[attr-defined]

    with (
        patch("snowguard.cve_tls._installed_package_version", return_value="4.7.1"),
        patch("snowguard.client.configure_corporate_tls", return_value=(True, "ok")) as mock_tls,
        patch.dict(sys.modules, {"snowflake": fake_sf_pkg, "snowflake.connector": fake_connector}),
        GuardedSnowflakeClient(profile=profile) as client,
    ):
        res = client.query("SELECT ORDER_ID, REVENUE_EUR FROM FACT_ORDERS")

    mock_tls.assert_called_once()
    fake_connector.connect.assert_called_once()
    assert res.row_count == 1
    assert res.rows[0]["ORDER_ID"] == "ORD-1"
