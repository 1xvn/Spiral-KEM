import json
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from readback import check, check_trace

TEMP = b".spiral-key-" + b"1" * 32 + b".tmp"
BEGIN = (b'fsync(5</lab/dir/' + TEMP + b'>) = 0\n'
         b'renameat2(4</lab/dir>, "' + TEMP + b'", 4</lab/dir>, "key.pem", RENAME_NOREPLACE) = ')
END = b'?\n+++ killed by SIGKILL +++\n'
PARENT = BEGIN + b'0\nfsync(4</lab/dir>) = ' + END


class Trace(unittest.TestCase):
    def test_stops(self):
        for raw, phase in [(BEGIN + END, "rename"), (PARENT, "parent")]:
            self.assertEqual(check_trace(raw, phase), (Path("/lab/dir"), TEMP.decode()))

    def test_wrong_stage(self):
        self.assertRaises(ValueError, check_trace, BEGIN + END, "parent")

    def test_missing_signal(self):
        self.assertRaises(ValueError, check_trace, PARENT.split(b"+++")[0], "parent")

    def test_mismatched_temp(self):
        self.assertRaises(ValueError, check_trace, PARENT.replace(TEMP, TEMP.replace(b"1", b"2"), 1), "parent")

    def test_mismatched_parent(self):
        self.assertRaises(ValueError, check_trace, PARENT.replace(b"fsync(4", b"fsync(7"), "parent")

    def test_completed_sync(self):
        self.assertRaises(ValueError, check_trace, PARENT.replace(b"?", b"0"), "parent")

    def test_extra_calls(self):
        self.assertRaises(ValueError, check_trace, PARENT + b'unlinkat(...) = 0\n', "parent")


class Evidence(unittest.TestCase):
    def setUp(self):
        self.row = json.loads((HERE / "observation.json").read_bytes())

    def test_archive(self):
        check(self.row)

    def test_success_instead_of_signal(self):
        self.row["interruptions"][0]["returncode"] = 0
        self.assertRaises(ValueError, check, self.row)

    def test_wrong_role(self):
        self.row["interruptions"][1]["fingerprints"]["tls"] = self.row["approved"]["auth"]
        self.assertRaises(ValueError, check, self.row)

    def test_reused_trace(self):
        a, b = self.row["interruptions"]
        b["trace_sha256"] = a["trace_sha256"]
        self.assertRaises(ValueError, check, self.row)

    def test_wrong_filename(self):
        self.row["interruptions"][1]["entries"] = ["auth.bin", "TEMP"]
        self.assertRaises(ValueError, check, self.row)

    def test_missing_close(self):
        self.row["fresh"]["authenticated_close"][1] = False
        self.assertRaises(ValueError, check, self.row)


if __name__ == "__main__":
    unittest.main()
