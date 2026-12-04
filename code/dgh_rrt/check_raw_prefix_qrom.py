"""Exact finite-alphabet checks for a conditional lift of processed F into a raw prefix."""
from collections import Counter
from decimal import Decimal, localcontext
from fractions import Fraction
from itertools import product
import json
from math import comb

from check_quotient_bounded import failure_fraction
from check_quotient_shake256 import check


def parse_toy(tail):
    residues = [symbol % 3 for symbol in tail if symbol < 6]
    return tuple(residues[:2]) if len(residues) >= 2 else None


def lift_toy(aux, v):
    """Keep the auxiliary positions, within-bin labels, rejected symbols and suffix."""
    out = list(aux)
    accepted = 0
    for i, symbol in enumerate(aux):
        if symbol < 6:
            out[i] = 3 * (symbol // 3) + v[accepted]
            accepted += 1
            if accepted == len(v):
                return tuple(out)
    return None


def toy_checks():
    tails = list(product(range(8), repeat=3))
    total = len(tails)
    failed = [tail for tail in tails if parse_toy(tail) is None]
    success = total - len(failed)
    p = Fraction(len(failed), total)
    check(p == Fraction(5, 32), "toy binomial tail")
    vs = list(product(range(3), repeat=2))
    real, good, finite = Counter(), Counter(), Counter()
    worst_tv = Fraction()
    fresh_agreements = set()
    for v in vs:
        fiber = [tail for tail in tails if parse_toy(tail) == v]
        choices = [lift_toy(aux, v) for aux in tails]
        counts = Counter(tail for tail in choices if tail is not None)
        check(len(fiber) == 48 and set(counts) == set(fiber), "all preimages and only preimages")
        for tail in fiber:
            check(Fraction(counts[tail], success) == Fraction(1, len(fiber)), "conditional mass")
        fresh_agreements.add(sum(Fraction(n, success)**2 for n in counts.values()))

        # Re-evaluate the same private row at the same input, including the one-bit beta.
        # Compare the whole joint law with a fresh, independent raw enumeration.
        for beta in (0, 1):
            joint = Counter()
            for aux, first in zip(tails, choices, strict=True):
                if first is not None:
                    second = lift_toy(aux, v)
                    joint[((beta,) + first, (beta,) + second)] += Fraction(1, success)
            expected = {((beta,) + y, (beta,) + y): Fraction(1, len(fiber)) for y in fiber}
            check(joint == expected, "same-input conditional joint law")

        # Real coupling uses its first row; the finite simulator tries two rows,
        # then uses a fixed success row with the prescribed v on double exhaustion.
        real_counts = Counter(aux if y is None else y for aux, y in zip(tails, choices, strict=True))
        fallback = v + (0,)
        finite_counts = Counter()
        for first, second in product(choices, repeat=2):
            selected = first if first is not None else second
            finite_counts[fallback if selected is None else selected] += 1
        check(set(finite_counts) == set(fiber), "finite simulator always parses to v")
        conditional_tv = sum(abs(Fraction(finite_counts[y], total**2) - Fraction(1, len(fiber)))
                             for y in fiber) / 2
        check(conditional_tv == p**2 * (1 - Fraction(1, len(fiber))), "finite sampler TV")
        worst_tv = max(worst_tv, conditional_tv)
        for beta in (0, 1):
            weight = Fraction(1, 2 * len(vs))
            for y, n in real_counts.items():
                real[(beta,) + y] += weight * Fraction(n, total)
            for y in fiber:
                good[(beta,) + y] += weight * Fraction(counts[y], success)
                finite[(beta,) + y] += weight * Fraction(finite_counts[y], total**2)

    uniform_joint = {(beta,) + y: Fraction(1, 2 * total) for beta in (0, 1) for y in tails}
    check(real == uniform_joint, "uniform real raw table marginal")
    good_joint = {y: Fraction(1, 2 * success) for y in uniform_joint if parse_toy(y[1:]) is not None}
    check(good == good_joint, "uniform conditional-success marginal")
    tv = sum(abs(real[y] - good[y]) for y in real) / 2
    finite_tv = sum(abs(finite[y] - good[y]) for y in good) / 2
    check(tv == p and finite_tv == worst_tv, "full-prefix TV distances")
    stops = Counter(2 if y[0] < 6 and y[1] < 6 else 3 for y in tails if parse_toy(y) is not None)
    check(fresh_agreements == {Fraction(1, 48)}, "fresh randomization breaks repeat consistency")
    check(stops == {2: 288, 3: 144}, "conditional stop position counts")
    return {"alphabet": 8, "accepted_symbols": 6, "value_alphabet": 3, "L": 3, "K": 2,
            "raw_prefixes_including_beta": len(real), "successful_tails": success,
            "failed_tails": len(failed), "tail_fiber_size": 48,
            "real_mass_per_prefix": str(next(iter(real.values()))),
            "good_mass_per_success_prefix": str(next(iter(good.values()))),
            "stop_positions_given_success": {i: str(Fraction(n, success)) for i, n in sorted(stops.items())},
            "TV_real_vs_good": str(tv), "double_aux_failure": str(p**2),
            "TV_two_aux_vs_good": str(finite_tv), "repeat_same_row_agreement": "1",
            "repeat_independent_aux_agreement_given_beta_v_success": str(fresh_agreements.pop()),
            "repeat_joint_laws_checked": 2 * len(vs), "aux_pairs_enumerated_per_v": total**2}


def full_parameters():
    length, needed = 9644, 9216
    numerator, denominator = failure_fraction(length)
    # Conditional preimage counts by the Kth accepted position t.
    # w[K] = 28^K * 256^(L-K); w[t+1]/w[t] = t/(64*(t-K+1)).
    w = 28**needed * 256**(length - needed)
    fiber_size = w
    for t in range(needed, length):
        w, remainder = divmod(w * t, 64 * (t - needed + 1))
        check(remainder == 0, "integer preimage recurrence")
        fiber_size += w
    check(w == comb(length - 1, needed - 1) * 28**needed * 4**(length - needed), "last bucket")
    check(9**needed * fiber_size * denominator == (denominator - numerator) * 256**length,
          "conditional preimages partition every successful tail")
    q_raw, q_d = 2**32, 2**20
    slots = q_raw + 2 * (q_d + 1)
    # 4*T*sqrt(p) + 4*q_raw*p < 2^-94, checked without rounded probabilities.
    slack = denominator - ((4 * q_raw * numerator) << 94)
    check(slack > 0 and ((4 * slots)**2 * numerator * denominator << 188) < slack**2,
          "total additive budget")
    check((4 * q_raw * numerator << 223) < denominator, "finite-simulator budget")
    with localcontext() as ctx:
        ctx.prec = 40
        p = Decimal(numerator) / Decimal(denominator)
        return {"F_prefix_bytes": 10028, "K": needed, "L": length,
                "fiber_size_bit_length": fiber_size.bit_length(), "fiber_partition_exact": True,
                "p_L_approx": format(p, ".14E"), "two_aux_failure_approx": format(p**2, ".14E"),
                "example": {"q_raw": q_raw, "q_D": q_d, "T_raw": slots,
                            "processed_F_direct_budget": 2 * q_raw,
                            "A2_raw_addend_approx": format(4 * slots * p.sqrt(), ".14E"),
                            "A2_finite_aux_addend_approx": format(4 * q_raw * p, ".14E"),
                            "finite_addend_lt_2^-223_exact": True, "sum_lt_2^-94_exact": True}}


if __name__ == "__main__":
    print(json.dumps({"toy": toy_checks(), "full_size": full_parameters()}, indent=2))
