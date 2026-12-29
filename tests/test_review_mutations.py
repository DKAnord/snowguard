"""Write-capable sessions must execute every statement."""

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from snowguard import GuardedSnowflakeClient, GuardPolicy
from snowguard.config import ConnectionProfile


class WriteCacheTests(TestCase):
    def test_equal_mutations_are_executed_twice(self):
        with TemporaryDirectory() as tmp, GuardedSnowflakeClient(
            profile=ConnectionProfile(name="mock", account="mock", user="test"),
            policy=GuardPolicy(read_only=False, allow_write=True),
            cache_dir=Path(tmp), cache_ttl_seconds=60,
        ) as client, patch.object(
            client, "_execute_live_with_qid", return_value=([], [], None)
        ) as execute:
            for _ in range(2):
                client.query("UPDATE orders SET quantity = quantity + 1 WHERE id = 7")
            self.assertEqual(execute.call_count, 2)
