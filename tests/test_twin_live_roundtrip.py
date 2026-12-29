"""Regression tests for 4-way snapshot->twin parity, clean-room config, and live_trial_stress CLI."""

from __future__ import annotations

import importlib.metadata
import importlib.util
import json
import tomllib
from decimal import Decimal
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

import snowguard
from snowguard.client import GuardedSnowflakeClient
from snowguard.config import ConnectionProfile, load_connections_toml
from snowguard.errors import SnowguardSecurityError
from snowguard.redact import REDACTED_MARKER

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_stress_module() -> Any:
    spec = importlib.util.spec_from_file_location(
        "live_trial_stress", REPO_ROOT / "scripts" / "live_trial_stress.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_four_way_snapshot_roundtrip_parity_types_null_pii_unicode_and_cwe1236(
    tmp_path: Path,
) -> None:
    rich_sql = """
    SELECT
        1 AS ROW_ID,
        CAST('12345.67' AS DECIMAL(12, 2)) AS AMOUNT_DEC,
        CAST('-0.05' AS DECIMAL(12, 2)) AS NEG_DEC,
        CAST('1234567890123456.78' AS DECIMAL(18, 2)) AS BIG_DEC,
        '2026-03-15' AS EVENT_DATE,
        TRUE AS IS_ACTIVE,
        CAST(NULL AS VARCHAR) AS NULL_STR,
        CAST(NULL AS DECIMAL(12, 2)) AS NULL_DEC,
        'ÆØÅ æøå Blåbærgrød' AS NORDIC_TEXT,
        '=1+1' AS FORMULA_CELL,
        'alice@example.invalid' AS CONTACT_EMAIL
    UNION ALL
    SELECT
        2 AS ROW_ID,
        CAST('480.00' AS DECIMAL(12, 2)),
        CAST('0.00' AS DECIMAL(12, 2)),
        CAST('9000000000000000.10' AS DECIMAL(18, 2)),
        NULL,
        FALSE,
        'non-null',
        NULL,
        'Søren Kierkegaard',
        '@SUM(A1:A2)',
        NULL
    """
    pq_dir, csv_dir = tmp_path / "pq_snap", tmp_path / "csv_snap"
    with GuardedSnowflakeClient(twin=True) as src:
        baseline = src.query(f"SELECT * FROM ({rich_sql}) sub ORDER BY ROW_ID")
        base_orders = src.query("SELECT * FROM ORDERS ORDER BY ORDER_ID")
        base_cust = src.query("SELECT * FROM CUSTOMERS ORDER BY CUSTOMER_ID")
        for fmt, target_dir in (("parquet", pq_dir), ("csv", csv_dir)):
            src.snapshot(rich_sql, target_dir, name="rich_types", fmt=fmt)
            src.snapshot("ORDERS", target_dir, fmt=fmt)
            src.snapshot("CUSTOMERS", target_dir, fmt=fmt)

    raw_csv = (csv_dir / "rich_types.csv").read_text(encoding="utf-8")
    assert "'=1+1" in raw_csv and "'@SUM(A1:A2)" in raw_csv
    assert "alice@example.invalid" not in raw_csv and REDACTED_MARKER in raw_csv

    for fmt_dir in (pq_dir, csv_dir):
        for prefer_sqlite in (False, True):
            with GuardedSnowflakeClient(twin=fmt_dir, prefer_sqlite_twin=prefer_sqlite) as twin:
                expected_engine = "twin:sqlite" if prefer_sqlite else "twin:duckdb"
                assert twin.backend_name == expected_engine
                assert {"RICH_TYPES", "ORDERS", "CUSTOMERS"}.issubset(set(twin.list_objects("tables")))

                desc = {c["name"]: c for c in twin.describe_table("RICH_TYPES")}
                assert desc["EVENT_DATE"]["type"] == "DATE"
                assert desc["IS_ACTIVE"]["type"] == "BOOLEAN"
                assert desc["AMOUNT_DEC"]["type"].startswith("DECIMAL(")
                assert desc["CONTACT_EMAIL"]["pii_redacted"] is True

                res = twin.query("SELECT * FROM RICH_TYPES ORDER BY ROW_ID")
                assert res.columns == baseline.columns
                assert res.redacted_columns == ["CONTACT_EMAIL"]
                assert res.rows == baseline.rows
                assert isinstance(res.rows[0]["AMOUNT_DEC"], Decimal)
                assert str(res.rows[1]["AMOUNT_DEC"]) == "480.00"
                assert str(res.rows[1]["NEG_DEC"]) == "0.00"
                assert res.rows[0]["BIG_DEC"] == Decimal("1234567890123456.78")
                assert res.rows[1]["BIG_DEC"] == Decimal("9000000000000000.10")
                assert res.rows[0]["IS_ACTIVE"] is True and res.rows[1]["IS_ACTIVE"] is False
                assert res.rows[1]["CONTACT_EMAIL"] is None
                assert res.rows[1]["EVENT_DATE"] is None
                assert "'=1+1" in res.to_safe_csv() and "'@SUM(A1:A2)" in res.to_safe_csv()

                null_q = twin.query("SELECT ROW_ID FROM RICH_TYPES WHERE CONTACT_EMAIL IS NULL AND EVENT_DATE IS NULL")
                assert [r["ROW_ID"] for r in null_q.rows] == [2]
                date_q = twin.query("SELECT ROW_ID FROM RICH_TYPES WHERE EVENT_DATE >= '2026-03-01'")
                assert [r["ROW_ID"] for r in date_q.rows] == [1]

                assert twin.query("SELECT * FROM ORDERS ORDER BY ORDER_ID").rows == base_orders.rows
                assert twin.query("SELECT * FROM CUSTOMERS ORDER BY CUSTOMER_ID").rows == base_cust.rows


def test_tampered_manifest_column_types_and_mixed_decimal_scales_safe(tmp_path: Path) -> None:
    from snowguard.storage import QueryResult, write_parquet_snapshot

    mixed_pq = tmp_path / "mixed.parquet"
    write_parquet_snapshot(
        [{"ID": 1, "AMT": Decimal("12.5")}, {"ID": 2, "AMT": Decimal("12.505")}],
        mixed_pq,
    )
    with GuardedSnowflakeClient(twin=tmp_path) as duck_client:
        res = duck_client.query("SELECT ID, AMT FROM MIXED ORDER BY ID")
        assert res.rows[0]["AMT"] == Decimal("12.500") and res.rows[1]["AMT"] == Decimal("12.505")

    qr = QueryResult(
        columns=["AMT"], rows=[{"AMT": Decimal("1.5")}, {"AMT": Decimal("1.555")}],
        row_count=2, truncated=False, redacted_columns=[], findings=[], backend="twin:duckdb",
        executed_sql="SELECT 1", elapsed_ms=0.1,
    )
    assert qr.to_arrow().num_rows == 2

    bad_dir = tmp_path / "tampered"
    bad_dir.mkdir()
    (bad_dir / "items.csv").write_text("ID,NAME\n1,Widget\n", encoding="utf-8")
    (bad_dir / "manifest.json").write_text(
        json.dumps({
            "datasets": {
                "items": {
                    "file": "items.csv",
                    "column_types": {"ID": "BIGINT", "NAME": "VARCHAR'); DROP TABLE ITEMS; --"},
                }
            }
        }),
        encoding="utf-8",
    )
    for prefer_sqlite in (False, True):
        with GuardedSnowflakeClient(twin=bad_dir, prefer_sqlite_twin=prefer_sqlite) as client:
            assert client.query("SELECT NAME FROM ITEMS").rows[0]["NAME"] == "Widget"


def test_pyproject_spdx_version_and_inline_private_key_rejection(tmp_path: Path) -> None:
    assert snowguard.__version__ == "0.7.2" == importlib.metadata.version("snowguard")
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == "0.7.2"
    assert pyproject["project"]["license"] == "MIT"

    for bad_key in ("private_key", "private_key_file_pwd"):
        bad_toml = tmp_path / f"{bad_key}.toml"
        bad_toml.write_text(
            f'[ro]\naccount = "org-acct"\nuser = "svc_user"\n{bad_key} = "inline-secret-val"\n',
            encoding="utf-8",
        )
        with pytest.raises(SnowguardSecurityError, match=f"plaintext '{bad_key}'"):
            load_connections_toml(bad_toml)

    jwt_prof = ConnectionProfile(name="ro", account="org-acct", user="svc_user", authenticator="SNOWFLAKE_JWT")
    with pytest.raises(SnowguardSecurityError, match="requires private_key_path"):
        jwt_prof.to_connect_params()


def test_live_trial_stress_cli_twin_json_and_zero_secret_live_output(
    capsys: pytest.CaptureFixture[str],
) -> None:
    stress = _load_stress_module()

    assert stress.main(["--twin"]) == 0
    table_out = capsys.readouterr().out
    assert "Summary: 12/12 passed" in table_out

    assert stress.main(["--twin", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["all_passed"] is True and report["passed"] == 12 == report["total"]
    by_name = {c["name"]: c for c in report["checks"]}
    assert by_name["cache_hit_sub_10ms"]["passed"] is True
    assert by_name["parquet_twin_parity"]["passed"] is True

    assert stress.main(["--twin", "--live"]) == 2
    assert stress.main(["--twin", "--profile", "ro"]) == 2
    capsys.readouterr()

    fake_session = {
        "account": "SYNTH_ACCT_SECRET_ID",
        "user": "SYNTH_SVC_SECRET_USER",
        "role": "SNOWGUARD_RO",
        "warehouse": "COMPUTE_WH",
        "secondary_roles": "NONE",
    }
    orig_init = GuardedSnowflakeClient.__init__

    def _fake_live_init(self: GuardedSnowflakeClient, **kw: Any) -> None:
        if not kw.get("twin"):
            orig_init(
                self,
                twin=True,
                policy=kw.get("policy"),
                cache_dir=kw.get("cache_dir"),
                cache_ttl_seconds=kw.get("cache_ttl_seconds", 0),
            )
            self.backend_name = "snowflake:readonly"
        else:
            orig_init(self, **kw)

    with (
        patch.object(GuardedSnowflakeClient, "__init__", _fake_live_init),
        patch.object(GuardedSnowflakeClient, "verify_live_session", return_value=fake_session),
    ):
        assert stress.main(["--live", "--json"]) == 0
    live_out = capsys.readouterr().out
    live_report = json.loads(live_out)
    assert live_report["mode"] == "live" and live_report["all_passed"] is True
    assert "SYNTH_ACCT_SECRET_ID" not in live_out
    assert "SYNTH_SVC_SECRET_USER" not in live_out
