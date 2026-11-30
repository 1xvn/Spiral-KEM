"""Reproducible public fixtures for the identity-map DGH-RRT prototype."""

import argparse
import json
from pathlib import Path
import random
import sys
import unittest

import dgh_rrt as d

SEED = 20261130
M0 = 4
MEASURED = {}


def monomial(index, value):
    return tuple(value % d.Q if i == index else 0 for i in range(d.N))


def scalar_wire(s, errors):
    return tuple(((s << j) + e) % d.Q for j, e in enumerate(errors))


def scalar_oracle(y):
    """Independent exhaustive circular-distance oracle for a single observation."""
    def near(x, v):
        r = (x - v) % d.Q
        return min(r, d.Q - r) <= d.BOUND
    return [s for s in range(d.Q) if all(near(s << j, v) for j, v in enumerate(y))]


class PrototypeChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rng = random.Random(SEED)

        def integral_poly():
            return tuple(rng.randint(-2 * d.Q, 2 * d.Q) for _ in range(d.N))

        cls.z = (integral_poly(), integral_poly(), integral_poly(), d.ZERO)
        cls.w = (integral_poly(), integral_poly(), integral_poly())
        cls.a0 = tuple(tuple(tuple(rng.randrange(d.Q) for _ in range(d.N)) for _ in range(M0))
                       for _ in range(d.H))
        # One signed monomial per entry gives non-constant T and negacyclic products.
        cls.t = tuple(tuple(monomial(rng.randrange(1, d.N), rng.choice((-1, 1)))
                            for _ in range(d.H * d.ELL)) for _ in range(M0))
        cls.a, cls.trapdoor = d.public_and_trapdoor(cls.a0, cls.t)

    def test_chain_reduction_and_representatives(self):
        z, w = self.z, self.w
        self.assertEqual(d.boundary1(d.boundary2(w)), (d.ZERO,))
        self.assertEqual(d.pi(d.boundary2(w)), (d.pi(w)[0], d.ZERO, d.ZERO, d.ZERO))
        self.assertEqual(d.pi(d.boundary1(z)), d.boundary1(d.pi(z)))
        self.assertEqual(d.pi(d.boundary2(d.pi(w))), d.pi(d.boundary2(w)))
        original = d.secret_from_cycle(z, (d.ZERO,) * 3)
        randomized = d.secret_from_cycle(z, w)
        self.assertEqual(original, d.pi(z)[:3])
        self.assertNotEqual(original[0], randomized[0])
        self.assertEqual(randomized[0], d.add(original[0], d.pi(w)[0]))
        self.assertEqual(randomized[1:], original[1:])
        self.assertEqual(d.homology_class(d.theta_inverse(randomized)), d.pi(z)[1:3])
        self.assertEqual(d.theta(d.theta_inverse(randomized)), randomized)
        with self.assertRaises(ValueError):
            d.secret_from_cycle((*z[:3], monomial(0, d.Q - 1)), w)
        with self.assertRaises(ValueError):
            d.secret_from_cycle((*z[:3], (d.Q,) + d.ZERO[1:]), w)

    def test_ring_and_public_trapdoor_identity(self):
        self.assertEqual(d.mul(monomial(255, 5), monomial(1, 7)), monomial(0, -35))
        self.assertEqual(d.mul(monomial(2, -3), monomial(4, 8)), monomial(6, -24))
        self.assertEqual([len(row) for row in self.a], [M0 + 36] * 3)
        self.assertEqual([len(row) for row in self.trapdoor], [36] * (M0 + 36))
        product = d.matmul(self.a, self.trapdoor)
        for r, row in enumerate(product):
            for j, poly in enumerate(row):
                want = monomial(0, 2 ** (j % 12)) if 12 * r <= j < 12 * (r + 1) else d.ZERO
                self.assertEqual(poly, want)

    def test_packed_forward_maximum_coefficients(self):
        maximum = (d.Q - 1,) * d.N
        width = M0 + d.H * d.ELL
        matrix = d.prepare_public_matrix(((maximum,) * width,) * d.H)
        expected = tuple(d.H * (2 * i + 2 - d.N) % d.Q for i in range(d.N))
        self.assertEqual(
            d.forward(matrix, (maximum,) * d.H, (d.ZERO,) * M0, (d.ZERO,) * (d.H * d.ELL)),
            (expected,) * width,
        )

    def test_prepared_trapdoor_accepts_constant_and_rejects_dense(self):
        t = ((d.ONE,) * (d.H * d.ELL),)
        trapdoor = t + d.gadget_identity()
        self.assertEqual(d.prepare_trapdoor(trapdoor).rows, (((1, 0),) * (d.H * d.ELL),))
        dense = ((d.add(d.ONE, monomial(1, 1)),) + t[0][1:],) + trapdoor[1:]
        with self.assertRaises(ValueError):
            d.prepare_trapdoor(dense)
        self.assertEqual(d.recover(dense, (d.ZERO,) * len(dense)).secret, (d.ZERO,) * d.H)

    def test_monomial_wrap_with_both_signs_and_right_addition(self):
        left = (monomial(d.N - 1, 1), monomial(1, 1))
        t = (
            (monomial(1, 1), monomial(1, -1)) + (monomial(1, 1),) * 34,
            (monomial(d.N - 1, 1),) + (monomial(d.N - 1, -1),) * 35,
        )
        right = (monomial(d.N - 1, 1),) + (d.ZERO,) * 35
        prepared = d.prepare_trapdoor(t + d.gadget_identity())
        expected = (d.add(monomial(0, -2), right[0]), monomial(0, 2)) + (d.ZERO,) * 34
        self.assertEqual(d.monomial_trapdoor_product(prepared, left + right), expected)

    def test_every_residue_with_boundary_errors(self):
        patterns = {
            "zero": (0,) * d.ELL,
            "plus_416": (416,) * d.ELL,
            "minus_416": (-416,) * d.ELL,
            "alternating": (416, -416) * 6,
            "reverse_alternating": (-416, 416) * 6,
        }
        for errors in patterns.values():
            for s in range(d.Q):
                self.assertEqual(d.decode_interval(scalar_wire(s, errors)), s)
        MEASURED["scalar_sweep"] = {"residues": d.Q, "patterns": list(patterns),
                                    "decoded": d.Q * len(patterns)}

    def test_oracle_and_invalid_intervals(self):
        # Independent exhaustive scan over all 3329 possible preimages.
        for s in (0, 1, 832, 1664, 3328):
            errors = tuple((83 * j + s) % 833 - 416 for j in range(d.ELL))
            y = scalar_wire(s, errors)
            self.assertEqual(scalar_oracle(y), [s])
            self.assertEqual(d.decode_interval(y), s)
        y = (417,) + (0,) * 11
        self.assertEqual(scalar_oracle(y), [])
        with self.assertRaises(ValueError):
            d.decode_interval(y)
        with self.assertRaises(ValueError):
            d.decode_interval((0,) * 11)
        for a, b, answer in ((-3, 2, -1), (-4, 2, -2), (-1, 3329, 0), (3, 2, 2)):
            self.assertEqual(d.ceil_div(a, b), answer)

    def test_trapdoor_roundtrips(self):
        rng = random.Random(SEED + 1)
        zero_e0 = (d.ZERO,) * M0
        zero_e1 = (d.ZERO,) * 36
        mixed_e0 = tuple(tuple(rng.randint(-3, 3) % d.Q for _ in range(d.N)) for _ in range(M0))
        mixed_e1 = tuple(tuple(rng.randint(-4, 4) % d.Q for _ in range(d.N)) for _ in range(36))
        alternating = tuple(tuple((416 if (i + j) % 2 == 0 else -416) % d.Q
                                  for i in range(d.N)) for j in range(36))
        # The last case changes the cycle representative but preserves its class.
        cases = [
            ("zero", self.w, zero_e0, zero_e1),
            ("plus_416", self.w, zero_e0, ((416,) * d.N,) * 36),
            ("minus_416", self.w, zero_e0, ((d.Q - 416,) * d.N,) * 36),
            ("alternating_wrap", self.w, zero_e0, alternating),
            ("nonzero_e0_e1", self.w, mixed_e0, mixed_e1),
            ("second_representative", (d.ZERO,) * 3, mixed_e0, mixed_e1),
        ]
        rows = []
        matrix = d.prepare_public_matrix(self.a)
        trapdoor = d.prepare_trapdoor(self.trapdoor)
        for label, w, e0, e1 in cases:
            with self.subTest(case=label):
                s = d.secret_from_cycle(self.z, w)
                reference = tuple(d.add(v, e) for v, e in
                                  zip(d.matvec(d.transpose(self.a), s), e0 + e1, strict=True))
                ciphertext = d.forward(matrix, s, e0, e1)
                self.assertEqual(ciphertext, reference)
                observed = d.matvec(d.transpose(self.trapdoor), ciphertext)
                self.assertEqual(d.monomial_trapdoor_product(trapdoor, ciphertext), observed)
                propagated = d.matvec(d.transpose(self.t), e0)
                combined = [d.add(u, v) for u, v in zip(propagated, e1, strict=True)]
                residuals = []
                below = above = 0
                for j, block in enumerate(observed):
                    for i, value in enumerate(block):
                        clean = ((1 << (j % 12)) * s[j // 12][i]) % d.Q
                        e = combined[j][i]
                        e = e if e <= d.Q // 2 else e - d.Q
                        self.assertEqual(value, (clean + e) % d.Q)
                        residuals.append(e)
                        below += clean + e < 0
                        above += clean + e >= d.Q
                self.assertLessEqual(max(map(abs, residuals)), 416)
                if label == "alternating_wrap":
                    self.assertGreater(min(below, above), 0)
                recovered = d.recover(trapdoor, ciphertext)
                self.assertEqual(recovered, d.recover(self.trapdoor, ciphertext))
                self.assertEqual(recovered.secret, s)
                self.assertEqual(recovered.reduced_cycle, (*s, d.ZERO))
                self.assertEqual(recovered.homology, d.pi(self.z)[1:3])
                rows.append({"case": label, "effective_error_min": min(residuals),
                             "effective_error_max": max(residuals), "wrap_below": below,
                             "wrap_above": above, "gadget_coefficients_checked": len(residuals),
                             "secret_coefficients_equal": 3 * d.N,
                             "homology_coefficients_equal": 2 * d.N})
        MEASURED["roundtrips"] = rows

    def test_raw_error_bounds_do_not_imply_effective_bound(self):
        # Constant at index 0 in R. S^t(e0,e1) has one coefficient 417.
        a0 = tuple((monomial(0, i + 1),) for i in range(3))
        t = ((d.ONE,) + (d.ZERO,) * 35,)
        a, trapdoor = d.public_and_trapdoor(a0, t)
        c = d.forward(a, (d.ZERO,) * 3, (monomial(0, 416),), (d.ONE,) + (d.ZERO,) * 35)
        obs = d.matvec(d.transpose(trapdoor), c)
        self.assertEqual(tuple(p[0] for p in obs[:12]), (417,) + (0,) * 11)
        with self.assertRaises(ValueError):
            d.recover(trapdoor, c)


if __name__ == "__main__":
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--json", type=Path)
    output = args.parse_args().json
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(PrototypeChecks)
    expected_tests = suite.countTestCases()
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    passed = result.wasSuccessful() and result.testsRun == expected_tests > 0 and not result.skipped
    if output:
        output.write_text(json.dumps({
            "verdict": "passed" if passed else "failed", "python": sys.version,
            "n": d.N, "q": d.Q, "h": d.H, "ell": d.ELL, "B": d.BOUND,
            "roundtrip_m0": M0, "fixture_seed": SEED, "tests_run": result.testsRun,
            "failures": len(result.failures), "errors": len(result.errors),
            "skipped": len(result.skipped), **MEASURED
        }, indent=2) + "\n")
    sys.exit(0 if passed else 1)
