"""Offline regression checks. No sockets, credentials or tool invocation."""
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from receive import associate, check


class RecordPoll(unittest.TestCase):
    def setUp(self):
        self.report = json.loads((HERE / "observations.json").read_bytes())
        self.events = self.report["rows"][1]["events"]

    def verify(self):
        with redirect_stdout(io.StringIO()):
            check(self.report)

    def reject(self):
        self.assertRaises(ValueError, self.verify)

    def test_complete(self):
        self.verify()

    def test_two_records_one_poll(self):
        self.assertEqual(associate(self.events)[-2:], [(74, 7, 2, 67), (19, 7, 2, None)])

    def test_split_client(self):
        self.report["lengths"][1][3] = [54, 20]
        self.reject()

    def test_wrong_server_length(self):
        self.events[self.events.index([65, "RECORD begin 74"])][1] = "RECORD begin 73"
        self.reject()

    def test_unpaired(self):
        self.events.remove([65, "RECORD begin 74"])
        self.reject()

    def test_missing_return(self):
        self.events.remove([85, "RECORD ok"])
        self.reject()

    def test_outside_poll(self):
        self.events[self.events.index([65, "RECORD begin 74"])][0] = 63
        self.events.sort()
        self.reject()

    def test_warning_outside_record(self):
        self.events.remove([83, "RECORD ok"])
        self.events.append([66, "RECORD ok"])
        self.events.sort()
        self.reject()

    def test_missing_stack(self):
        self.events.remove([69, "decrypt_incoming"])
        self.reject()

    def test_wrong_stage(self):
        self.events.remove([25, "READ pending"])
        self.reject()

    def test_truncated(self):
        self.events.pop()
        self.reject()

    def test_clean_exit(self):
        self.report["rows"][0]["memcheck"] = 0
        self.reject()

    def test_wrong_build(self):
        for row in self.report["rows"]:
            row["elf"] = "0" * 64
        self.reject()


if __name__ == "__main__":
    unittest.main()
