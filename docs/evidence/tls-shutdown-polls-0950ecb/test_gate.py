"""Fixed event streams and saved-run controls. No network or tool invocation."""
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from check_gate import check
from gate import pending_prefix, wait_for_pending


class Gate(unittest.TestCase):
    prefix = b"READ end 17\nREAD begin 1\nREAD pending\n"

    def test_exact_prefix(self):
        raw = b"READ begin 17\n" + self.prefix
        self.assertEqual(pending_prefix(raw + b"READ begin 1\n"), raw)

    def test_incomplete(self):
        for i in range(len(self.prefix)):
            self.assertIsNone(pending_prefix(self.prefix[:i]))

    def test_wrong_order(self):
        self.assertRaises(ValueError, pending_prefix, b"READ begin 1\nREAD pending\n")

    def test_already_closed(self):
        self.assertRaises(ValueError, pending_prefix, self.prefix.replace(b"pending", b"end 0"))

    def test_unrelated_pending(self):
        self.assertIsNone(pending_prefix(b"READ begin 40\nREAD pending\n"))

    def test_expired_deadline(self):
        with patch("gate.time.monotonic", return_value=5):
            self.assertRaises(TimeoutError, wait_for_pending, Mock(), 4)

    def test_wait_limit(self):
        log = Mock()
        log.read_bytes.return_value = b"READ end 17\n"
        with patch("gate.time.monotonic", side_effect=[1, 1, 3]), patch("gate.time.sleep"):
            self.assertRaises(TimeoutError, wait_for_pending, log, 20)
        log.read_bytes.assert_called_once()


class Evidence(unittest.TestCase):
    def setUp(self):
        self.data = json.loads((HERE / "observations.json").read_bytes())
        self.events = self.data["rows"][2]["events"]

    def verify(self):
        with redirect_stdout(io.StringIO()):
            check(self.data)

    def reject(self):
        self.assertRaises(ValueError, self.verify)

    def test_saved_run(self):
        self.verify()

    def test_missing_gate(self):
        self.data["gates"].pop()
        self.reject()

    def test_wrong_prefix(self):
        self.data["gates"][1]["prefix_sha256"] = "a" * 64
        self.reject()

    def test_same_poll_as_close(self):
        self.events.remove([103, "RECORD begin 19"])
        self.events.remove([104, "RECORD ok"])
        for pair in self.events:
            if pair[0] >= 97:
                pair[0] += 2
        self.events.extend([[97, "RECORD begin 19"], [98, "RECORD ok"]])
        self.events.sort()
        with self.assertRaisesRegex(ValueError, "server read and attempt"):
            self.verify()

    def test_missing_pending(self):
        self.events.remove([101, "READ pending"])
        self.reject()

    def test_wrong_tls_origin(self):
        self.events[self.events.index([22, "fork_finish"])][1] = "eddsa_digest"
        self.reject()

    def test_wrong_body_origin(self):
        self.events[self.events.index([57, "eddsa_digest"])][1] = "fork_finish"
        self.reject()

    def test_no_error_summary(self):
        self.events.pop()
        self.reject()

    def test_timeout(self):
        self.data["rows"][0]["memcheck"] = 124
        self.reject()

    def test_wrong_binary(self):
        for r in self.data["rows"]:
            r["elf"] = "a" * 64
        self.reject()


if __name__ == "__main__":
    unittest.main()
