"""A manifest can change the typed contents of an unchanged CSV."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from snowguard import GuardedSnowflakeClient


class ManifestScopeTests(TestCase):
    def test_metadata_change_only(self):
        with TemporaryDirectory() as tmp:
            source = Path(tmp)
            (source / "items.csv").write_text("X\n007\n", encoding="utf-8")
            for kind, expected in (("TEXT", "007"), ("INTEGER", 7)):
                entry = {"file": "items.csv", "column_types": {"X": kind}}
                (source / "manifest.json").write_text(
                    json.dumps({"datasets": {"items": entry}}), encoding="utf-8"
                )
                with GuardedSnowflakeClient(
                    twin=source, prefer_sqlite_twin=True,
                    cache_dir=source / "cache", cache_ttl_seconds=60,
                ) as client:
                    self.assertEqual(client.query("SELECT X FROM ITEMS").rows, [{"X": expected}])
