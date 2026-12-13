"""Known-answer counter traces, without running the engine."""
import unittest

from protocol_rust.fuzzing.record_control import read_engine


def fixed_log():
    rows = ["CONTROL callback 1 E 0", "CONTROL callback 2 B 3", "CONTROL callback 3 A 3",
            "CONTROL callback 4 C 4", "#4 INITED cov: 7 ft: 10"]
    for n in range(8):
        rows.extend([f"CONTROL retry {2*n+1} B", f"CONTROL applied {2*n+2} B A",
                     f"CONTROL callback {n+5} A 3"])
    return "\n".join(rows + ["#12 DONE cov: 7 ft: 10", "Done 12 runs in 0 second(s)",
                            "stat::number_of_executed_units: 12"])


class RecordCounts(unittest.TestCase):
    def test_attempts_are_not_callback_or_step_counts(self):
        counts = read_engine(fixed_log(), 0)["counts"]
        self.assertEqual([counts[k] for k in ("attempts", "retry", "applied", "callback",
                                              "initial_commands", "live_commands")],
                         [16, 8, 8, 12, 10, 34])

    def test_missing_duplicated_inconsistent_and_failed(self):
        log = fixed_log()
        for old, new in [("retry 1 B", "retry 3 B"), ("CONTROL retry 1 B\n", ""),
                         ("applied 2 B A", "applied 2 B B"), ("callback 5 A", "callback 5 B"),
                         ("callback 4 C 4", "callback 4 C 3"), ("#4 INITED", "#5 INITED"),
                         ("#12 DONE", "#13 DONE"), ("12 runs", "0 runs")]:
            with self.subTest(old=old), self.assertRaises(ValueError):
                read_engine(log.replace(old, new), 0)
        for tail in ("timeout", "thread 'main' panicked", "ERROR: AddressSanitizer",
                     "CONTROL callback 13 A 3", "CONTROL applied 16 B A"):
            with self.subTest(tail=tail), self.assertRaises(ValueError):
                read_engine(log + "\n" + tail, 0)
        with self.assertRaises(ValueError):
            read_engine(log, 1)
