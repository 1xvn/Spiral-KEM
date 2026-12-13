"""Small invented log records for the offline #56 recount only."""
import json
import unittest

from readback import engine, replay, sha


LOG = """#2 INITED cov: 1
#7 DONE cov: 3
Done 7 runs in 1 second(s)
stat::number_of_executed_units: 7
"""
ENTRY = {"status": "passed", "exit": 0,
         "feedback": {"initialization_executed": 2, "executed": 7}}


class ReadbackTests(unittest.TestCase):
    def test_known_counts(self):
        self.assertEqual(engine(LOG, ENTRY, "exit"),
                         dict(init=2, executed=7, done_seconds=1, engine_exit=0))

    def test_missing_completion_or_exit(self):
        with self.assertRaises(ValueError):
            engine(LOG.split("stat::")[0], ENTRY, "exit")
        with self.assertRaises(KeyError):
            engine(LOG, {"status": "passed", "feedback": ENTRY["feedback"]}, "exit")

    def test_no_search(self):
        for value in (0, 2):
            with self.subTest(value=value), self.assertRaises(ValueError):
                engine(LOG.replace("7", str(value)),
                       dict(ENTRY, feedback=dict(ENTRY["feedback"], executed=value)), "exit")

    def test_exit_or_timeout_even_with_counts(self):
        for change in ({"exit": 1}, {"exit": None}, {"process_timeout": True}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                engine(LOG, dict(ENTRY, **change), "exit")
        with self.assertRaises(ValueError):
            engine(LOG + "ERROR: libFuzzer: timeout\n", ENTRY, "exit")

    def test_counts_must_agree(self):
        with self.assertRaises(ValueError):
            engine(LOG.replace("Done 7", "Done 9"), ENTRY, "exit")

    def test_saved_file_requires_exactly_one_replay(self):
        data = b"public"
        row = json.dumps(dict(sha256=sha(data), canonical=False, status=1)) + "\n"
        manifest = [dict(file="corpus/sample", sha256=sha(data), bytes=len(data), canonical=False)]
        diff = dict(status="passed", mismatches=[], expected_files=1, checked_files=1,
                    canonical_checked=0, malformed_checked=1)

        def count(n):
            files = {"corpus-manifest.json": json.dumps(manifest),
                     "replay/batch-0000.log": (row * n).encode(), "replay/batch-0000.stderr.log": b""}
            return replay(files, "", "c", {"corpus/sample": data}, diff)["replayed"]

        self.assertEqual(count(1), 1)
        for n in (0, 2):
            with self.subTest(n=n), self.assertRaises(ValueError):
                count(n)
