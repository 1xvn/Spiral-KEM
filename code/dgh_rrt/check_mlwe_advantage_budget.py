"""Exact arithmetic checks for the m0=6 decisional-MLWE review (Python 3.10+)."""
import json
from collections import Counter
from fractions import Fraction
from itertools import product
from math import isqrt

from check_quotient_bounded import failure_fraction
from check_quotient_bounds import scalar_tails


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pow2(exponent):
    return Fraction(2) ** exponent


def log_bin(value):
    """e with 2^e <= value < 2^(e+1), using integer comparisons."""
    estimate = value.numerator.bit_length() - value.denominator.bit_length()
    return estimate if value >= pow2(estimate) else estimate - 1


def sqrt_bounds(value, bits=384):
    scale = 1 << bits
    k = isqrt((value.numerator * scale**2) // value.denominator)
    lo = Fraction(k, scale)
    hi = lo if lo**2 == value else Fraction(k + 1, scale)
    require(lo**2 <= value <= hi**2, "invalid root enclosure")
    return lo, hi


def normal_form_control():
    """Enumerate one pivot and two retained, differently distributed rows over F5."""
    q = 5
    field = range(q)
    cbd = (-1, 0, 0, 1)
    ternary = (-1, 0, 1)
    real, target, fake = Counter(), Counter(), Counter()
    for a in range(1, q):
        inv = pow(a, -1, q)
        for a1, a2 in product(field, repeat=2):
            w1, w2 = -a1 * inv % q, -a2 * inv % q
            for s, e0, e1, e2 in product(field, cbd, cbd, ternary):
                b0 = (a*s + e0) % q
                real[w1, w2, (a1*s + e1 + w1*b0) % q, (a2*s + e2 + w2*b0) % q] += 1
            for b0, b1, b2 in product(field, repeat=3):
                fake[w1, w2, (b1+w1*b0) % q, (b2+w2*b0) % q] += 1
    for w1, w2, r, e1, e2 in product(field, field, cbd, cbd, ternary):
        target[w1, w2, (w1*r+e1) % q, (w2*r+e2) % q] += (q-1)*q
    require(real == target, "conditional real challenge distribution")
    require(len(fake) == q**4 and set(fake.values()) == {(q-1)*q}, "uniform challenge")
    return {"field": q, "conditional_real_outcomes_with_multiplicity": sum(real.values()),
            "conditional_fake_outcomes_with_multiplicity": sum(fake.values())}


def distribution_checks():
    q, n = 3329, 256
    require(all(q % p for p in range(2, isqrt(q) + 1)), "prime modulus")
    require(q % 512 != 1 and q**2 % 512 == 1, "CRT degree")
    field_size = q**2
    invertible = ((1 - Fraction(1, field_size)) * (1 - Fraction(1, field_size**2))) ** (n // 2)
    require(999988 < invertible * 10**6 < 999989, "two-row pivot probability")
    cbd = Counter(a-b for a, b in product(range(2), repeat=2))
    nine = range(-4, 5)
    sums = Counter()
    for x, weight in cbd.items():
        for y in nine:
            sums[x+y] += weight
    tv = sum(abs(Fraction(count, 36) - Fraction(int(z in nine), 9))
             for z, count in sums.items()) / 2
    outside = Fraction(sums[-5] + sums[5], 36)
    require(tv == outside == Fraction(1, 18), "independent convolution")
    require(sum(c for x, c in cbd.items() if x % 2 == 0) == sum(cbd.values()) // 2,
            "CBD1 parity")
    require(sum(x % 2 == 0 for x in nine) == 5, "U9 parity")
    require(q % 256 == 1 and q < 128**64, "Thm 3.2 modulus/unit sufficient condition fails")
    require(3**2 < q**2, "Thm 3.2 even the weakest entropy test fails")
    require(all(20**((d+m)**2) > q**(d*m) for d, m in [(3, 3), (2, 39)]),
            "prior search theorem modulus tests")
    return {"normal_form_toy": normal_form_control(), "CRT_factors_degree_2": n//2, "pivot_success_ppm_strict": [999988, 999989],
            "CBD1_plus_U9_TV_from_U9_one_coordinate": str(tv),
            "outside_U9_one_coordinate": str(outside),
            "theorem_3_2_support_vs_minimum": [3**2, q**2]}


def budget(qf, qh, qd, raw_calls, tau_bits, delta, iota, nu, p):
    # qf is already the processed-F budget; raw_calls=None for #41.
    q1, q2, q3 = qf + 4*qh, qf + 2*qh + 1, qh + qd + 1
    multiplier = 2 * (1 + 2*q1)
    root_lo, root_hi = sqrt_bounds(3*iota)
    # D2=Q2 and D3=Q3. sqrt(N)=3329^256 exactly.
    common = (4*q2+1)*delta*(q2+qd) + Fraction(4*q3, 3329**256) + 2*iota
    lo, hi = common + root_lo*(q2+qd), common + root_hi*(q2+qd)
    if raw_calls is not None:
        require(qf == 2*raw_calls, "#44 compute/uncompute budget")
        calls = raw_calls + 2*(qd+1)
        p_lo, p_hi = sqrt_bounds(p)
        lo += 4*calls*p_lo + 4*raw_calls*p
        hi += 4*calls*p_hi + 4*raw_calls*p
    tau = pow2(-tau_bits)
    row = {"model": "44-raw" if raw_calls is not None else "41-processed",
           "qF_processed": qf, "qR_raw": raw_calls, "qH": qh, "qD": qd,
           "Q1_Q2_Q3": [q1, q2, q3], "multiplier": multiplier, "tau": f"2^-{tau_bits}"}
    e = log_bin(lo)
    require(pow2(e) <= lo <= hi < pow2(e+1), "boundary in additive interval")
    row["additive_floor_log2"] = e
    if lo >= tau:
        row["status"] = "no_room_in_this_bound"
        return row
    require(hi < tau, "insufficient precision for subtraction")
    allowance_lo = ((tau-hi)/multiplier)**2 - nu
    allowance_hi = ((tau-lo)/multiplier)**2 - nu
    require(allowance_lo > 0, "no positive allocation")
    b = log_bin(allowance_lo)
    require(pow2(b) <= allowance_lo <= allowance_hi < pow2(b+1), "boundary in budget interval")
    row.update(status="conditional_room", Sigma_sufficient=f"2^{b}",
               Sigma_threshold_floor_log2=b)
    return row


def main():
    distribution = distribution_checks()
    q, n = 3329, 256
    size = q**512
    nu = Fraction(3**(77*n), q**(39*n))
    iota = Fraction(size*(size-1), 2 * 9**(36*n))
    delta = 6144 * scalar_tails()[1]
    p = Fraction(*failure_fraction(9644))
    require(nu < pow2(-85578) and iota < pow2(-17233) and delta < pow2(-149),
            "#41 finite bounds")
    require(pow2(-258) < p < pow2(-257), "#43 finite tail")
    # #41 takes a processed-F count; #44 charges two such queries per raw call.
    cases = [(2, 1, 1, None, 128), (2, 1, 1, 1, 96), (2, 1, 1, 1, 128),
             (2**33, 2**20, 2**20, 2**32, 64)]
    rows = [budget(*case, delta, iota, nu, p) for case in cases]
    require([row["status"] for row in rows] ==
            ["conditional_room", "conditional_room", "no_room_in_this_bound", "conditional_room"],
            "model controls")
    require((4*(1+2*(1+1)))**2 * p > pow2(-256), "raw term alone exceeds 2^-128")
    print(json.dumps({"distribution_checks": distribution, "budget_examples": rows}, indent=2))


if __name__ == "__main__":
    main()
