"""Exercise the generated GDB observer against synthetic metadata only."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from verify_return import generate, verify_sites, verify_saved, target


class Return(unittest.TestCase):
    def observe(self, first="ff" * 16, second="ff" * 16, thread=1, stack=1024,
                dest=256, length=78, vector=256, size=94):
        fake = Mock()
        fake.error = RuntimeError
        fake.selected_frame.return_value.read_register.side_effect = [
            0x127780, 808, 0x127780, 986, 0x127751, 1024, 256, 78, 0x127780,
            stack, dest, length, 0x1420, 1, 512]
        fake.selected_thread.side_effect = [Mock(ptid=i) for i in (1, thread, 1)]
        memory = fake.selected_inferior.return_value.read_memory
        memory.return_value = vector.to_bytes(8, "little") + size.to_bytes(8, "little")
        answers = iter((first, second))
        commands = []

        def execute(command, to_string):
            if command.startswith("monitor"):
                commands.append(command)
                return next(answers)

        fake.execute.side_effect = execute
        with tempfile.TemporaryDirectory() as d, patch.dict(sys.modules, gdb=fake), \
                patch.dict(os.environ, TX_BASE="0", TX_EDGE="0", TX_OUTPUT=d):
            exec(compile(generate(), "shadow-observer", "exec"), {})
            sites = (Path(d) / "sites.txt").read_bytes()
            if sites == b"unmatched-copy\n":
                self.assertEqual(commands, ["monitor get_vbits 0x438 16"])
                memory.assert_not_called()
            else:
                self.assertEqual(commands, ["monitor get_vbits 0x438 16"] * 2)
                memory.assert_called_once_with(512, 16)
            return sites

    def test_saved_case_and_partial_marks(self):
        verify_sites(self.observe())
        verify_sites(self.observe(first="01" * 16))

    def test_defined_return_distinct_from_unavailable(self):
        result = self.observe(first="00" * 16)
        self.assertEqual(result, b"seal-return 78 16 0\ncopy-source 78 16 16\nmatched-iovec 0 94\n")
        self.assertRaises(ValueError, verify_sites, result)

    def test_shadow_unavailable(self):
        for kw in (dict(first="V bits unavailable"), dict(second=""), dict(first="ff" * 15)):
            sites = self.observe(**kw)
            self.assertIn(b"unavailable", sites)
            self.assertRaises(ValueError, verify_sites, sites)

    def test_different_copy(self):
        for kw in (dict(stack=1088), dict(dest=272), dict(thread=2), dict(length=77)):
            self.assertEqual(self.observe(**kw), b"unmatched-copy\n")

    def test_different_iovec(self):
        for kw in (dict(vector=264), dict(size=95)):
            self.assertEqual(self.observe(**kw), b"unmatched-storage\n")

    def test_missing_warning(self):
        vec = [(0, 127), (1, 6), (2, 824), (0, 1002), (0, 94), (0, 142), (0, 79), (0, 24)]
        lines = [f"**1** TX writev {i} {n} 0 0 0" for i, n in vec]
        lines[4] = "**1** TX writev 0 94 78 94 16"
        self.assertRaises(ValueError, target, "\n".join(lines))

    def test_changed_record(self):
        row = json.loads((HERE / "observation.json").read_bytes())
        verify_saved(row)
        for field, changed in [("return", [78, 16, None]), ("copy", [78, 16, 0]),
                               ("lines", [28, 0, 57]), ("exits", {}), ("log_sha256", "0" * 64)]:
            self.assertRaises(ValueError, verify_saved, dict(row, **{field: changed}))


if __name__ == "__main__":
    unittest.main()
