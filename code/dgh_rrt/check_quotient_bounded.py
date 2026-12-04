"""Exact binomial checks and full-size boundary fixtures for bounded quotient F."""
from decimal import Decimal, localcontext
from hashlib import sha256, shake_256
from io import BytesIO
from math import comb
import json
from unittest.mock import patch

import quotient_shake256 as kem
from check_quotient_shake256 import GOLDEN, check, fixture_inputs, openssl_xof, pack

NEEDED = 9216


def failure_fraction(length):
    """Count 64-ary strings with < NEEDED successes, 63 symbols denoting success."""
    denominator = 64**length
    term = numerator = 1  # zero successes
    for count in range(1, NEEDED):
        term = term * (length - count + 1) * 63 // count
        numerator += term

    # Independent complementary count by number of rejections, using Horner's rule.
    success = 0
    for rejects in range(length - NEEDED + 1):
        success = 63 * success + comb(length, rejects)
    check(numerator + success * 63**NEEDED == denominator, "complementary count")
    return numerator, denominator


def probability_checks():
    check(kem.TAIL_LIMIT == 9644 and kem.F_MAX_BYTES == 10028, "selected budget")
    rows = []
    with localcontext() as ctx:
        ctx.prec = 45
        for length in (9600, 9643, 9644, 9728):
            n, d = failure_fraction(length)
            p = Decimal(n) / Decimal(d)
            meets_target = (n << 256) <= d
            check(meets_target == (length >= 9644), "target at candidate")
            rows.append({"tail_bytes": length, "p_approx": format(p, ".14E"),
                         "log2_p_approx": format(p.ln() / Decimal(2).ln(), ".9f"),
                         "at_most_2^-256_exact": meets_target})
        n, d = failure_fraction(kem.TAIL_LIMIT)
        check((n << 257) < d < (n << 258), "strict dyadic interval")
        q_f, q_d = 2**32, 2**20
        calls = q_f + 2 * (q_d + 1)
        win = 2 * calls * (Decimal(n) / Decimal(d)).sqrt()
        # 4*T*sqrt(p) < 2^-94, squared and cross-multiplied over integers.
        check(((4 * calls)**2 * n << 188) < d, "A2 budget example")
        example = {"q_F": q_f, "q_D": q_d, "T": calls, "win_gap_at_most_approx": format(win, ".14E"),
                   "A2_addend_at_most_approx": format(2 * win, ".14E"), "A2_addend_lt_2^-94_exact": True}
    return {"candidate_tails": rows, "strict_interval": "2^-258 < p < 2^-257",
            "query_budget_example": example}


def check_kem():
    pk, sk, classes, h, z = fixture_inputs()
    old = json.loads((GOLDEN / "check.json").read_bytes())["decaps"]["normal"]
    wire = (GOLDEN / "ciphertext.bin").read_bytes()
    expected_key = bytes.fromhex(old["key_hex"])
    bounded = kem.encaps(pk, read=BytesIO(classes).read, bounded=True)
    check(bounded == (wire, expected_key), "bounded encaps vs frozen bytes")
    check(kem.decaps(sk, wire, bounded=True) == expected_key, "bounded decaps vs frozen key")

    # 9,215 valid zero-valued errors; last allowed byte alone decides success.
    common = bytes(384) + bytes([4]) * (NEEDED - 1) + bytes([252]) * (9644 - NEEDED)
    f_input = kem.F_TAG + pack(h)
    boundaries = {}
    for name, last in (("last_byte_success", 5), ("one_short", 255)):
        prefix = common + bytes([last])
        check(len(prefix) == 10028, "prefix length")
        # This outside byte would complete even the one-short stream under #42.
        unbounded_left, unbounded_right = kem.sample_errors(iter(prefix + bytes([5])))
        check(unbounded_right[-1][-1] == 1, "unbounded control")
        sizes, hashes = [], []

        class FixedPrefix:
            def digest(self, n):
                sizes.append(n)
                check(n == len(prefix), "never squeeze beyond cap")
                return prefix

        def substitute(message):
            if message == f_input:
                return FixedPrefix()
            check(message.startswith(kem.H_TAG), "no resampling or second F domain")
            hashes.append(message)
            return shake_256(message)

        with patch.object(kem, "shake_256", side_effect=substitute):
            errors = kem._encryption_errors(pack(h), True)
            encaps = kem.encaps(pk, read=BytesIO(classes).read, bounded=True)
            if last < 252:
                check(errors == (unbounded_left, unbounded_right), "same full errors at last byte")
                ct, key = encaps
                expected_h = kem.H_TAG + pack(h) + ct
                check(kem.decaps(sk, ct, bounded=True) == key == openssl_xof(expected_h, 32), name)
                check(hashes == [expected_h, expected_h], "normal H inputs")
            else:
                check(errors is None and encaps is None and not hashes, "abort without key or H")
                expected_h = kem.H_TAG + z + wire
                for _ in range(2):
                    check(kem.decaps(sk, wire, bounded=True) == openssl_xof(expected_h, 32), name)
                check(hashes == [expected_h, expected_h], "consistent implicit rejection on repeat")
        check(sizes == [10028] * (3 if last < 252 else 4), "one fixed prefix per evaluation")
        boundaries[name] = {"tail_accepts": NEEDED if last < 252 else NEEDED - 1,
                            "F_digest_request_bytes": sizes,
                            "encaps": "ciphertext_and_key" if last < 252 else "explicit_failure",
                            "decaps": "normal" if last < 252 else "fallback_twice",
                            "H_calls": len(hashes)}
    return {"ciphertext_bytes": len(wire), "ciphertext_sha256": sha256(wire).hexdigest(),
            "shared_key_hex": expected_key.hex(), "frozen_encaps_and_decaps_match": True,
            "boundary_fixtures": boundaries}


if __name__ == "__main__":
    print(json.dumps({"probability": probability_checks(), "kem": check_kem()}, indent=2))
