"""Offline regression checks for links between the archived series."""
import contextlib
import io
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import linked


class LinkedReplay(unittest.TestCase):
    def setUp(self):
        self.reports = [linked.load(name) for name in linked.SERIES]
        self.memory = linked.load("memory", "summary.json")
        self.stops = linked.load("restore-interruption", "observation.json")
        self.restore = (linked.ROOT / "leaf-and-restore-0950ecb/restore.txt").read_text()
        self.builds = (linked.ROOT / "isolated-release-0950ecb/builds.txt").read_text()

    def replay(self):
        releases = linked.check_recovery(self.memory, self.stops, self.restore, self.builds)
        with contextlib.redirect_stdout(io.StringIO()):
            return linked.check_series(self.reports, releases)

    def test_printed_contexts(self):
        self.assertEqual(list(self.replay().values()),
                         [(1, 2, 4), (0, 2, 4), (0, 2, 4), (1, 2, 4)])

    def test_cross_series_duplicate(self):
        self.reports[0][0]["log_sha256"] = self.reports[1]["rows"][0]["log_sha256"]
        with self.assertRaisesRegex(ValueError, "reused log digest"):
            self.replay()

    def test_copied_leaf(self):
        for row in self.reports[0]:
            row["leaf"] = self.reports[1]["rows"][0]["leaf"]
        with self.assertRaisesRegex(ValueError, "reused leaf digest"):
            self.replay()

    def test_swapped_image(self):
        for row in self.reports[0]:
            row["elf"] = self.reports[2]["rows"][0]["elf"]
        with self.assertRaisesRegex(ValueError, "diagnostic pair"):
            self.replay()

    def test_missing_run(self):
        self.reports[0].pop()
        with self.assertRaisesRegex(ValueError, "incomplete set"):
            self.replay()

    def test_mislabeled_exit(self):
        self.reports[0][0]["memcheck"] = 0
        with self.assertRaisesRegex(ValueError, "exit or time"):
            self.replay()

    def test_bad_interruption_server(self):
        self.stops["fresh"]["server_elf_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "retained release"):
            self.replay()

    def test_missing_live_server(self):
        self.restore = self.restore.replace("live server ELF", "unavailable")
        with self.assertRaisesRegex(ValueError, "restore identities"):
            self.replay()

    def test_inconsistent_final_pair(self):
        before, final = self.builds.split("\nfinal\n")
        digest = final.split("c ELF ")[1].split()[0]
        self.builds = before + "\nfinal\n" + final.replace("c ELF " + digest, "c ELF " + "0" * 64)
        with self.assertRaisesRegex(ValueError, "independent build"):
            self.replay()


if __name__ == "__main__":
    unittest.main()
