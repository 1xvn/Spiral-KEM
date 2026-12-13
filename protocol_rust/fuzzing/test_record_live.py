"""Known counter traces only. No live run in CI."""
import unittest

from protocol_rust.fuzzing.record_live import read_engine


LOG = """LIVE 1 0 0
LIVE 2 14 3
#2 INITED cov: 1 ft: 2
DISPATCH 2 success
LIVE 3 18 4
LIVE 4 18 4
DISPATCH 100 fallback
LIVE 5 1 0
#5 DONE cov: 4 ft: 5
Done 5 runs in 1 second(s)
SLOTS 2
  [  0 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa] sz:     0 runs:     1 succ:     0 focus: 0
  [  1 bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb] sz:    14 runs:     1 succ:     1 focus: 0
stat::number_of_executed_units: 5
"""


class LiveTotals(unittest.TestCase):
    def test_extra_callback_is_not_a_mutation(self):
        totals = read_engine(LOG, 0, 5)
        for key, value in dict(initialization_callbacks=2, later_callbacks=3,
                               initialization_steps=3, later_steps=8, live_steps=11,
                               attempts=102, retries=100, failed_calls=101,
                               successful_calls=1, fallbacks=1, applied=2,
                               corpus_slots=2, corpus_runs=2).items():
            self.assertEqual(totals[key], value, key)

    def test_incomplete_or_contradictory(self):
        for old, new in [("LIVE 1 0 0", ""), ("LIVE 4 18 4", "LIVE 4 18 3"),
                         ("LIVE 3 18 4", "LIVE 2 18 4"), ("DISPATCH 2 success", ""),
                         ("100 fallback", "99 fallback"), ("SLOTS 2", "SLOTS 3"),
                         ("runs:     1", "runs:     0"), ("#2 INITED", "#1 INITED"),
                         ("Done 5 runs", "Done 4 runs"), ("stat::", "")]:
            with self.subTest(old=old), self.assertRaises(ValueError):
                read_engine(LOG.replace(old, new), 0, 5)
        for code, limit, extra in [(1, 5, ""), (0, 4, ""), (0, 6, ""), (0, 5, "timeout"),
                                   (0, 5, "ERROR: AddressSanitizer"), (0, 5, "thread 't' panicked")]:
            with self.subTest(extra=extra, limit=limit), self.assertRaises(ValueError):
                read_engine(LOG + extra, code, limit)
