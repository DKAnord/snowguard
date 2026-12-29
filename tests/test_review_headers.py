"""Preserve repeated CSV columns in the SQLite twin."""

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from snowguard import GuardedSnowflakeClient


class CsvHeadersTests(TestCase):
    def test_repeated_headers_and_ragged_rows(self):
        with TemporaryDirectory() as tmp:
            (Path(tmp) / "items.csv").write_text(
                "X,X,X_2\nleft,right,other\n\nshort\n", encoding="utf-8"
            )
            with GuardedSnowflakeClient(twin=tmp, prefer_sqlite_twin=True) as client:
                rows = client.query("SELECT X, X_3, X_2 FROM ITEMS ORDER BY X").rows
        self.assertEqual(rows, [
            {"X": "left", "X_3": "right", "X_2": "other"},
            {"X": "short", "X_3": None, "X_2": None},
        ])
