"""Check callback filtering and negative archive controls without opening sockets."""
import contextlib
import io
import json
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from observe_lengths import Headers, SSL
from verify import verify


class Capture(unittest.TestCase):
    def test_filter_and_group(self):
        h = Headers()
        h.observe(1, 0, 256, None, 5, None, None)  # Outside send
        h.current = []
        for direction, kind in [(0, 256), (1, 22), (1, 23), (1, 257)]:
            h.observe(direction, 0, kind, None, 5, None, None)
        for length in (38, 77):
            raw = b"\x17\x03\x03" + length.to_bytes(2, "big")
            h.observe(1, 0, 256, SSL._ffi.new("unsigned char[]", raw), 5, None, None)
        h.groups.append(h.current)
        h.current = None
        self.assertEqual(h.finish(), [[38, 77]])

    def test_bad_headers(self):
        for raw in (b"\x17", b"\x16\x03\x03\x00\x20", b"\x17\x03\x02\x00\x20"):
            h = Headers()
            h.current = [163]
            h.observe(1, 0, 256, SSL._ffi.new("unsigned char[]", raw), len(raw), None, None)
            h.groups.append(h.current)
            h.current = None
            self.assertRaises(ValueError, h.finish)

    def test_empty_group(self):
        h = Headers()
        h.groups = [[163], []]
        self.assertRaises(ValueError, h.finish)

    def test_callback_error(self):
        h = Headers()
        h.groups = [[163]]
        h.error()
        self.assertRaises(ValueError, h.finish)


class Archive(unittest.TestCase):
    def setUp(self):
        self.report = json.loads((HERE / "observations.json").read_bytes())

    def read(self):
        with contextlib.redirect_stdout(io.StringIO()):
            verify(self.report)

    def test_actual(self):
        self.read()

    def test_split_equal_total(self):
        self.report["lengths"][1][0] = [100, 63]
        self.assertRaises(ValueError, self.read)

    def test_missing_connection(self):
        self.report["rows"].pop()
        self.assertRaises(ValueError, self.read)

    def test_digest(self):
        self.report["headers_sha256"] = "a" * 64
        self.assertRaises(ValueError, self.read)

    def test_exit(self):
        self.report["rows"][1]["memcheck"] = 0
        self.assertRaises(ValueError, self.read)

    def test_summary(self):
        self.report["rows"][2]["events"].pop()
        self.assertRaises(ValueError, self.read)

    def test_wrong_elf_for_all(self):
        for row in self.report["rows"]:
            row["elf"] = "f" * 64
        self.assertRaises(ValueError, self.read)


if __name__ == "__main__":
    unittest.main()
