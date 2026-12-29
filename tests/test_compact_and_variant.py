"""Tests for MCP columnar `compact` token-diet output and nested VARIANT/ARRAY PII airlock."""

from __future__ import annotations

import json
from types import SimpleNamespace

from snowguard.mcp_server import SnowguardMcpServer
from snowguard.redact import REDACTED_MARKER, dumps_strict_json, redact_rows


def _make_fake_client(columns: list[str], rows: list[dict[str, object]]) -> object:
    class _FakeRes:
        def __init__(self) -> None:
            self.columns = columns
            self.rows = rows
            self.row_count = len(rows)
            self.truncated = False
            self.completeness = "complete"
            self.redacted_columns: list[str] = []

        def to_dict(self) -> dict[str, object]:
            return {
                "columns": self.columns,
                "rows": self.rows,
                "row_count": self.row_count,
                "truncated": self.truncated,
                "completeness": self.completeness,
                "redacted_columns": self.redacted_columns,
            }

        def to_markdown_table(self) -> str:
            return "| " + " | ".join(self.columns) + " |"

    return SimpleNamespace(
        policy=SimpleNamespace(redact_pii=True),
        query=lambda sql, params=None: _FakeRes(),
    )


def test_mcp_compact_format_parity_and_token_savings() -> None:
    cols = ["SHIPMENT_ID", "PORT_OF_DISCHARGE", "CARRIER_CODE", "PLANT_CODE", "CONTAINER_COUNT", "TOTAL_AMOUNT_EUR"]
    rows = [
        {
            "SHIPMENT_ID": f"SHP-{i:04d}",
            "PORT_OF_DISCHARGE": "DKCPH",
            "CARRIER_CODE": "MAEU",
            "PLANT_CODE": f"P{(i % 4) + 1}",
            "CONTAINER_COUNT": i + 1,
            "TOTAL_AMOUNT_EUR": f"{1000 + i * 25}.50",
        }
        for i in range(40)
    ]
    srv = SnowguardMcpServer(_make_fake_client(cols, rows))  # type: ignore[arg-type]
    full_payload, full_err = srv._call_tool("snowflake_read_query", {"sql": "SELECT 1", "format": "json"})
    cmp_payload, cmp_err = srv._call_tool("snowflake_read_query", {"sql": "SELECT 1", "format": "compact"})
    assert not full_err and not cmp_err
    assert cmp_payload["columns"] == cols
    assert cmp_payload["row_count"] == 40
    rebuilt = [dict(zip(cmp_payload["columns"], r, strict=True)) for r in cmp_payload["rows"]]
    assert rebuilt == rows

    full_bytes = len(dumps_strict_json(full_payload).encode("utf-8"))
    cmp_bytes = len(dumps_strict_json(cmp_payload).encode("utf-8"))
    assert cmp_bytes <= full_bytes * 0.70, f"expected >=30% reduction: {cmp_bytes} vs {full_bytes}"


def test_redact_rows_scrubs_3_level_nested_variant_array_pii() -> None:
    nested = {
        "shipment": "SHP-9001",
        "parties": [
            {
                "role": "CONSIGNEE",
                "customer_name": "Nordic Demo Corp",
                "contacts": [
                    {
                        "email": "ops-lead@example.invalid",
                        "phone": "+45 33 11 22 33",
                        "bank": {"iban": "DK5000400440116243"},
                    }
                ],
            }
        ],
    }
    clean, _ = redact_rows(["SHIPMENT_ID", "PAYLOAD_JSON"], [{"SHIPMENT_ID": "SHP-9001", "PAYLOAD_JSON": json.dumps(nested)}])
    out_txt = json.dumps(clean)
    assert REDACTED_MARKER in out_txt
    for secret in ("Nordic Demo Corp", "ops-lead@example.invalid", "+45 33 11 22 33", "DK5000400440116243"):
        assert secret not in out_txt
    assert "SHP-9001" in out_txt and "CONSIGNEE" in out_txt
