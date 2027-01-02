"""Check the generated observer with synthetic locations and shadow metadata."""
from pathlib import Path
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from verify_slot import check_saved, check_sites, generate, target


class Slot(unittest.TestCase):
    def observe(self, store=0xe3bd2, after=0xe3bd6, addr=1079, thread=1,
                stack=1024, masks="01" * 16):
        events = iter([
            (0x127780, dict(r12=808)), (0x127780, dict(r12=986)),
            (0x12774f, dict(r12=78, rdi=1079, rsp=1024)),
            (store, dict(rbx=1079)), (after, dict(rbx=addr)),
            (0x127751, dict(rsp=stack, r13=256, r12=78)),
            (0x127780, dict(rsp=1024, r13=256, r12=78)),
            (0x1420, dict(rdx=1, rsi=512)),
        ])
        fake = Mock()
        fake.error = RuntimeError
        frame = fake.selected_frame.return_value
        queries = []
        memory = fake.selected_inferior.return_value.read_memory
        memory.return_value = (256).to_bytes(8, "little") + (94).to_bytes(8, "little")

        def execute(cmd, to_string):
            if cmd == "continue":
                pc, regs = next(events)
                frame.read_register.side_effect = dict(regs, pc=pc).__getitem__
                fake.selected_thread.return_value.ptid = thread if pc == after else 1
            elif cmd.startswith("monitor"):
                queries.append((frame.read_register("pc"), cmd))
                return masks if len(queries) == 1 else "ff" * 16
            else:
                self.assertEqual(cmd, "detach")

        fake.execute.side_effect = execute
        with tempfile.TemporaryDirectory() as d, patch.dict(sys.modules, gdb=fake), \
                patch.dict(os.environ, TX_BASE="0", TX_EDGE="0", TX_OUTPUT=d):
            exec(compile(generate(), "observer", "exec"), {})
            self.assertEqual(queries, [(pc, "monitor get_vbits 0x438 16")
                                       for pc in (0xe3bd6, 0x127751, 0x127780)])
            memory.assert_called_once_with(512, 16)
            return (Path(d) / "sites.txt").read_bytes()

    def test_matched_and_marked(self):
        check_sites(self.observe())

    def test_after_defined(self):
        result = self.observe(masks="00" * 16)
        self.assertIn(b"post-store 0xe3bd2 78 16 0\n", result)
        self.assertRaises(ValueError, check_sites, result)

    def test_unavailable(self):
        for bad in ("V bits unavailable", "", "ff" * 15):
            result = self.observe(masks=bad)
            self.assertIn(b"unavailable", result)
            self.assertRaises(ValueError, check_sites, result)

    def test_wrong_slot_or_thread(self):
        for change in (dict(addr=1080), dict(stack=1008), dict(thread=2)):
            self.assertRaisesRegex(ValueError, "unmatched", self.observe, **change)

    def test_skipped_status_site(self):
        self.assertRaisesRegex(ValueError, "unexpected stop", self.observe, after=0xe3bd9)

    def test_missing_warning(self):
        vec = [(0, 127), (1, 6), (2, 824), (0, 1002), (0, 94), (0, 142), (0, 79), (0, 24)]
        lines = [f"**1** TX writev {i} {n} 0 0 0" for i, n in vec]
        lines[4] = "**1** TX writev 0 94 78 94 16"
        self.assertRaises(ValueError, target, "\n".join(lines))

    def test_changed_record(self):
        row = json.loads((HERE / "observation.json").read_bytes())
        check_saved(row)
        for field, value in (("post_store", [78, 16, None]), ("returned", [78, 16, 0]),
                             ("store_pc", "0x0"), ("exits", {}), ("log", "0" * 64)):
            self.assertRaises(ValueError, check_saved, dict(row, **{field: value}))


if __name__ == "__main__":
    unittest.main()
