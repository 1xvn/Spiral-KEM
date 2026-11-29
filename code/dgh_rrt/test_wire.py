import unittest

import wire
import dgh_rrt as d


class WireChecks(unittest.TestCase):
    def test_profile_bytes_and_order(self):
        for kind, row_count in wire.ROWS.items():
            rows = tuple(tuple(tuple((r + 93 * j + 5 * i) % d.Q for i in range(d.N))
                               for j in range(wire.COLS)) for r in range(row_count))
            raw = wire.encode(kind, rows)
            packed = b"".join(sum(x << (12 * i) for i, x in enumerate(p)).to_bytes(384, "little")
                              for row in rows for p in row)
            self.assertEqual(raw, b"DGR1" + kind + bytes((1, 0, 0)) + packed)
            self.assertEqual(wire.decode(kind, raw), rows)

    def test_invalid_header_length_and_coefficient(self):
        raw = wire.encode(b"C", ((d.ZERO,) * wire.COLS,))
        for invalid in (raw[:-1], raw + b"\0", b"DGR2" + raw[4:], raw[:8] + b"\xff\xff\xff" + raw[11:]):
            with self.assertRaises(ValueError):
                wire.decode(b"C", invalid)
