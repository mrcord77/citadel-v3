"""A live log can advance while a verifier is reading it."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from verify_qualification_soak import verify


class Snapshot(unittest.TestCase):
    def test_rollover_retries_without_waiving_discontinuity(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            plan = dict(mode="72h",seconds=259200,trials=100,hashes={})
            (root/"plan.json").write_text(json.dumps(plan))
            def row(count):
                return json.dumps(dict(state="RUNNING",denied=count,exact=count,trials=0,
                                       maximum_read=.1,maximum_gap=2,elapsed=(count-1)*2))
            log = root/"progress.jsonl"
            log.write_text(row(1)+"\n"+row(31)+"\n")
            state = root/"state.json"
            state.write_text(row(31))
            original = Path.read_text
            stale = [row(1)]
            def read(path):
                return stale.pop() if path == state and stale else original(path)
            with patch.object(Path,"read_text",read):
                self.assertEqual(verify(root)["exact"],31)
            log.write_text(row(1)+"\n"+row(61)+"\n")
            state.write_text(row(61))
            with self.assertRaises(AssertionError):
                verify(root)


if __name__ == "__main__":
    unittest.main()
