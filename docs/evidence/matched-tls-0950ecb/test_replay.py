"""Check the committed observations and reject inconsistent variants."""
import contextlib
import io
import json
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import replay


class Archive(unittest.TestCase):
    def setUp(self):
        self.rows = json.loads((HERE / "observations.json").read_bytes())

    def run_reader(self):
        with contextlib.redirect_stdout(io.StringIO()):
            replay.check(self.rows)

    def rejected(self):
        with self.assertRaises(ValueError):
            self.run_reader()

    def test_archived_failures(self):
        self.run_reader()

    def test_same_log(self):
        self.rows[3]["log_sha256"] = self.rows[0]["log_sha256"]
        self.rejected()

    def test_same_tool_but_different_executable(self):
        self.rows[2]["elf"] = "0" * 64
        self.rejected()

    def test_different_cert(self):
        self.rows[0]["leaf"] = "0" * 64
        self.rejected()

    def test_missing_poll(self):
        self.rows[0]["events"].remove([61, "READ pending"])
        self.rejected()

    def test_wrong_read_site(self):
        events = self.rows[1]["events"]
        events[events.index([40, "ReadExact"])][1] = "ReadProbe"
        self.rejected()

    def test_wrong_origin(self):
        events = self.rows[1]["events"]
        events[events.index([20, "fork_finish"])][1] = "eddsa_digest"
        self.rejected()

    def test_truncated(self):
        self.rows[3]["events"].pop()
        self.rejected()

    def test_clean_exit(self):
        self.rows[1]["memcheck"] = 0
        self.rejected()


if __name__ == "__main__":
    unittest.main()
