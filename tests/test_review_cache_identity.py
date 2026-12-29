"""Cache identity must preserve bind values and limit provenance."""

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from snowguard import GuardedSnowflakeClient, GuardPolicy


class CacheIdentityTests(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.client = GuardedSnowflakeClient(
            twin=True, prefer_sqlite_twin=True, policy=GuardPolicy(max_rows=1),
            cache_dir=Path(tmp.name), cache_ttl_seconds=60,
        )
        self.addCleanup(self.client.close)

    def test_equal_length_binary_values_are_distinct(self):
        sql = "SELECT hex(?) AS value"
        self.assertEqual(self.client.query(sql, [b"A"]).rows[0]["value"], "41")
        self.assertEqual(self.client.query(sql, [b"B"]).rows[0]["value"], "42")

    def test_user_limit_and_probe_are_distinct(self):
        sql = "SELECT ORDER_ID FROM ORDERS ORDER BY ORDER_ID"
        self.assertEqual(self.client.query(sql + " LIMIT 1").completeness, "user_limited")
        self.assertEqual(self.client.query(sql).completeness, "truncated_rows")
        self.assertTrue(self.client.query(sql).backend.endswith(":cache"))
