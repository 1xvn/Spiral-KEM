"""Offline controls. The fake debugger exposes one descriptor and shadow metadata."""
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from check import check, source, target


class Range(unittest.TestCase):
    def observe(self, masks="ff" * 16, base=256, size=94, thread=7):
        fake = Mock()
        fake.error = RuntimeError
        frame = fake.selected_frame.return_value
        frame.read_register.side_effect = [0x127780, 808, 0x127780, 986, 0x127780, 78,
                                           256, 1024, 0x1420, 1, 512]
        fake.selected_thread.side_effect = [Mock(ptid=7), Mock(ptid=thread)]
        memory = fake.selected_inferior.return_value.read_memory
        memory.return_value = base.to_bytes(8, "little") + size.to_bytes(8, "little")
        commands = []

        def execute(s, to_string):
            if s.startswith("monitor"):
                commands.append(s)
                return masks

        fake.execute.side_effect = execute
        with tempfile.TemporaryDirectory() as d, patch.dict(sys.modules, gdb=fake), \
                patch.dict(os.environ, TX_BASE="0", TX_EDGE="0", TX_OUTPUT=d):
            runpy.run_path(str(HERE / "watch.py"))
            self.assertEqual(commands, ["monitor get_vbits 0x438 16"])
            if thread == 7:
                memory.assert_called_once_with(512, 16)
            else:
                memory.assert_not_called()
            return (Path(d) / "sites.txt").read_text()

    def test_shadow_only(self):
        source(self.observe())
        source(self.observe("01" * 16))

    def test_defined_is_distinct(self):
        self.assertEqual(self.observe("00" * 16), "copy-source 78 16 0\nmatched-iovec 0 94\n")

    def test_unavailable(self):
        for s in ("V bits unavailable", "", "ff" * 15, "__" * 16):
            result = self.observe(s)
            self.assertIn("unavailable", result)
            self.assertRaises(ValueError, source, result)

    def test_wrong_descriptor(self):
        for kw in (dict(base=257), dict(size=93), dict(thread=8)):
            self.assertRaises(ValueError, source, self.observe(**kw))

    def test_missing_warning(self):
        lines = [f"**1** TX writev {i} {n} 0 0 0" for i, n in
                 [(0, 127), (1, 6), (2, 824), (0, 1002), (0, 94), (0, 142), (0, 79), (0, 24)]]
        lines[4] = "**1** TX writev 0 94 78 94 16"
        self.assertRaises(ValueError, target, "\n".join(lines))

    def test_changed_extract(self):
        for k, v in [("writev", [0, 94, 77, 93, 16]), ("copy_source", [78, 16, None]),
                     ("matched_iovec", [1, 94]), ("collector", 0), ("debugger", 1)]:
            rows = json.loads((HERE / "observations.json").read_bytes())
            check(rows)
            rows[1][k] = v
            self.assertRaises(ValueError, check, rows)


if __name__ == "__main__":
    unittest.main()
