"""Exact radius sweep and isolated decoder checks for the m0=6 quotient KEM."""
import argparse
from collections import Counter
from fractions import Fraction
from io import BytesIO
from itertools import product
from math import ceil, floor
import json
from pathlib import Path
import random
from unittest.mock import patch

import dgh_rrt as d
import quotient_shake256 as kem
from check_mlwe_advantage_budget import log_bin, pow2, require, sqrt_bounds
from check_prefix_polynomial import exponent_interval, threshold
from check_quotient_bounded import failure_fraction
from check_quotient_bounds import scalar_tails
from check_quotient_shake256 import GOLDEN, H, digest, fixture_inputs, openssl_xof, pack
from quotient_secret_experiment import SEED, force_error, run_case


def marginal_histogram():
    """Integer masses for |centered effective error|, averaged over keys and coins."""
    m = 6*d.N
    cbd1 = [a-b for a, b in product((0, 1), repeat=2)]
    cbd2 = [a+b-c-e for a, b, c, e in product((0, 1), repeat=4)]
    products = Counter(x*y for x in cbd1 for y in cbd2)
    weights = [products[i] // 2 for i in range(-2, 3)]
    require(weights == [1, 4, 22, 4, 1] and sum(products.values()) == 64, "product law")
    mass = [1]
    for _ in range(m):
        padded = [0]*4 + mass + [0]*4
        mass = [padded[i] + 4*(padded[i+1] + padded[i+3]) + 22*padded[i+2] + padded[i+4]
                for i in range(len(mass)+4)]
    hist = [0]*(d.Q//2+1)
    for i, count in enumerate(mass):
        for last_error in range(-4, 5):
            residue = (i-2*m+last_error) % d.Q
            hist[min(residue, d.Q-residue)] += count
    denominator = 9*32**m
    require(sum(hist) == denominator, "folded mass normalization")
    return hist, denominator


def radius_sweep():
    r, h, dec = 2**32, 2**20, 2**20
    q1, q2, q3 = 2*r+4*h, 2*r+2*h+1, h+dec+1
    slots, k = r+2*(dec+1), 2*(1+2*q1)
    p = Fraction(*failure_fraction(9644))
    size = d.Q**(2*d.N)
    nu = Fraction(3**(77*d.N), d.Q**(39*d.N))
    iota = Fraction(size*(size-1), 2*9**(36*d.N))
    offset = Fraction(4*q3, d.Q**d.N) + 2*iota + 8*slots**2*p + 8*r**2*p**2
    root_lo, root_hi = sqrt_bounds(3*iota, bits=512)
    scale = 2**512
    # Outward dyadics for the common offset, keeping all 139 comparisons small.
    offset_lo = Fraction(floor((offset + (q2 + dec) * root_lo) * scale), scale)
    offset_hi = Fraction(ceil((offset + (q2 + dec) * root_hi) * scale), scale)
    cutoff = pow2(-129)
    hist, denominator = marginal_histogram()
    rows, values = [], {}
    tail = sum(hist[416:])
    for b in range(416, 555):
        require(6*b < d.Q and 2*b < 2**(d.ELL-1), "decoder hypotheses")
        tail -= hist[b]
        upper = Fraction(24*d.N*tail, denominator)
        variable = (4*q2+1)*(q2+dec)*upper
        lo, hi = variable+offset_lo, variable+offset_hi
        require(hi <= cutoff or lo > cutoff, "threshold unresolved")
        rows.append((b, tail, exponent_interval(lo, hi), int(hi <= cutoff)))
        values[b] = upper, lo, hi

    selected = next(b for b, _, _, meets in rows if meets)
    require(len(rows) == 139 and all(meets == (b >= selected) for b, _, _, meets in rows),
            "complete monotone sweep")
    focus = {}
    for b in sorted({416, selected-1, selected, 554}):
        upper, lo, hi = values[b]
        require(upper == 24*d.N*scalar_tails(bound=b)[1], "independent #39 coefficient recurrence")
        normalized = lo*2**129*10**9 // 1
        require(normalized == hi*2**129*10**9 // 1, "certified relative interval")
        focus[b] = {"class_upper_approx": format(float(upper), ".10e"),
                    "class_upper_floor_log2": log_bin(upper),
                    "non_MLWE_floor_log2": exponent_interval(lo, hi),
                    "floor_1e9_times_non_MLWE_over_cutoff": normalized,
                    "target_2^-128": threshold(lo, hi, k, nu, 128)}
    return selected, rows, {"bounds_checked": len(rows), "selected_B": selected,
                            "tail_denominator": "9*32^1536", "class_union_multiplier": 24*d.N,
                            "qR_qH_qD": [r, h, dec], "T_R": slots, "Q1_Q2_Q3": [q1, q2, q3],
                            "K": k, "radii": focus}


def toy_checks():
    # Compare the actual interval routine with direct membership in every radius box.
    q, ell = 13, 4
    observations = list(product(range(q), repeat=ell))
    results = []
    for b in (1, 2):
        owners = {}
        for s in range(q):
            for errors in product(range(-b, b+1), repeat=ell):
                y = tuple(((s << j)+e) % q for j, e in enumerate(errors))
                require(y not in owners, "overlapping radius boxes")
                owners[y] = s
        with patch.multiple(d, Q=q, ELL=ell, BOUND=b):
            for y in observations:
                try:
                    answer = d.decode_interval(y)
                except ValueError:
                    answer = None
                require(answer == owners.get(y), "interval vs exhaustive box oracle")
        results.append({"B": b, "observations": len(observations), "accepted": len(owners),
                        "rejected": len(observations)-len(owners), "mismatches": 0})
    return results


def full_checks(b):
    require(d.BOUND == 416, "original reference radius")
    pk, sk, coins, h, z = fixture_inputs()
    ct, ss = kem.encaps(pk, read=BytesIO(coins).read, bounded=True)
    original = json.loads((GOLDEN/"check.json").read_text())
    require(ct == (GOLDEN/"ciphertext.bin").read_bytes() and
            ss.hex() == original["decaps"]["normal"]["key_hex"], "frozen encaps vector")

    def zero_observation(value):
        # X[17] is the j=0 coordinate of the first retained gadget block.
        polys = [d.ZERO]*41
        polys[17] = (value,) + d.ZERO[1:]
        return pack(polys)

    mutated = list(kem.decode(ct, 41))
    mutated[5] = ((mutated[5][0]+1) % d.Q,) + mutated[5][1:]
    cases = [("normal", ct, pack(h), pack(h)),
             ("previous_417", zero_observation(417), z, pack((d.ZERO, d.ZERO))),
             ("outside", zero_observation(b+1), z, None),
             ("mismatch", pack(mutated), z, pack(h))]
    traces = {}
    with patch.object(d, "BOUND", b):
        for name, wire, selected, reencrypt in cases:
            with patch.object(kem, "shake_256", wraps=kem.shake_256) as shake:
                got = kem.decaps(sk, wire, bounded=True)
            transcript = [call.args[0] for call in shake.call_args_list]
            hash_input = H + selected + wire
            expected = ([] if reencrypt is None else [kem.F_TAG+reencrypt]) + [hash_input]
            require(transcript == expected and got == openssl_xof(hash_input, 32), name)
            require(name != "normal" or got == ss, "shared key agreement")
            traces[name] = {"wire_SHA256": digest(wire), "F_calls": len(transcript)-1,
                            "H_calls": 1, "H_input_SHA256": digest(hash_input),
                            "public_fixture_key_hex": got.hex()}
        packed = d.prepare_public_matrix(pk)
        boundary = []
        for error in (-b-1, -b, b, b+1):
            boundary.append(run_case(f"forced_{error:+}", pk, packed, sk.trapdoor,
                                     random.Random(SEED), force_error(sk.trapdoor, error), error))
    require(d.BOUND == 416, "reference radius restored")
    for name, old_name in [("normal", "normal"), ("previous_417", "base_reject"),
                           ("mismatch", "reencryption_mismatch")]:
        record = original["decaps"][old_name]
        require(traces[name]["wire_SHA256"] == record["wire_sha256"] and
                traces[name]["public_fixture_key_hex"] == record["key_hex"], "frozen case match")
    return {"B": b, "bounded_F_bytes": kem.F_MAX_BYTES, "ciphertext_bytes": len(ct),
            "decaps": traces, "in_support_boundaries": boundary}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sweep", required=True, type=Path, help="write exact marginal counts as TSV")
    args = parser.parse_args()
    selected, rows, summary = radius_sweep()
    result = {"sweep": summary, "toy_F13_ell4": toy_checks(), "full_size": full_checks(selected)}
    with args.sweep.open("w", encoding="ascii", newline="\n") as out:
        out.write("B\tmarginal_tail_count\tfloor_log2_non_MLWE\tnon_MLWE_at_most_2^-129\n")
        for row in rows:
            out.write("\t".join(map(str, row))+"\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
