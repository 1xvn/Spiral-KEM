"""Changes to the saved evidence must be detected without running a TLS session."""
import contextlib
import io
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import replay


class Readback(unittest.TestCase):
    def setUp(self):
        self.rows = json.loads((replay.HERE / "observations.json").read_bytes())

    def check_rows(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            replay.replay(self.rows)
        return output.getvalue()

    def test_all_diagnostics_stay_failed(self):
        self.assertEqual(self.check_rows().count("strict failed"), 3)

    def test_incomplete_pair(self):
        self.rows.pop(1)
        with self.assertRaisesRegex(ValueError, "row count"):
            self.check_rows()

    def test_reused_log(self):
        self.rows[2]["log_sha256"] = self.rows[1]["log_sha256"]
        with self.assertRaisesRegex(ValueError, "log_sha256"):
            self.check_rows()

    def test_echo_cannot_be_counted_as_eof(self):
        self.rows[1]["caller_delta"] = self.rows[0]["caller_delta"]
        with self.assertRaisesRegex(ValueError, "wrong read site"):
            self.check_rows()

    def test_wrong_origin(self):
        self.rows[2]["stack"][-1] = self.rows[0]["stack"][-1]
        with self.assertRaisesRegex(ValueError, "diagnostic"):
            self.check_rows()

    def test_collector_failure_cannot_be_upgraded(self):
        self.rows[2]["collector_exit"] = 0
        with self.assertRaisesRegex(ValueError, "strict status"):
            self.check_rows()


if __name__ == "__main__":
    unittest.main()
