"""Existing snapshot contents must survive invalid metadata."""

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from snowguard import GuardedSnowflakeClient
from snowguard.errors import SnowguardError


class SnapshotPreservationTests(TestCase):
    def test_bad_manifest_preserves_previous_files(self):
        with TemporaryDirectory() as tmp, GuardedSnowflakeClient(
            twin=True, prefer_sqlite_twin=True,
        ) as client:
            dataset = Path(tmp) / "orders.csv"
            manifest = Path(tmp) / "manifest.json"
            for content in ("{", "[]", '{"datasets": []}'):
                with self.subTest(content=content):
                    dataset.write_bytes(b"previous")
                    manifest.write_text(content, encoding="utf-8")
                    with self.assertRaises(SnowguardError):
                        client.snapshot("ORDERS", tmp, fmt="csv")
                    self.assertEqual(dataset.read_bytes(), b"previous")
                    self.assertEqual(manifest.read_text(encoding="utf-8"), content)
