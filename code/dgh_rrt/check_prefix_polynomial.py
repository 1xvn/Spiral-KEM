"""Marked-row polynomial controls and exact advantage budgets for the raw-prefix game."""
import json
from collections import Counter
from fractions import Fraction
from itertools import product
from math import comb

from check_mlwe_advantage_budget import log_bin, pow2, require, sqrt_bounds
from check_quotient_bounded import failure_fraction
from check_quotient_bounds import scalar_tails


def law(outcomes):
    counts = Counter(outcomes)
    total = sum(counts.values())
    return {key: Fraction(n, total) for key, n in counts.items()}


def mixture(base, alternate, theta):
    return {key: (1-theta)*base.get(key, 0) + theta*alternate.get(key, 0)
            for key in base.keys() | alternate.keys()}


def lift(aux, v):
    return (aux // 3)*3 + v if aux < 6 else None


def check_mark_coupling(banks, density, expected):
    """Freeze the row pair, then mix with an independent persistent mark."""
    pairs = law(banks)
    selected = Counter()
    for (v, base, alternate), mass in pairs.items():
        for bit, weight in ((0, 1-density), (1, density)):
            row = (base, alternate)[bit]
            # Two XOR calls to the same address must undo each other.
            reply = 5 ^ row
            require(reply ^ (base, alternate)[bit] == 5, "repeat consistency")
            selected[v, row] += mass * weight
    require(selected == expected, "joint processed output and selected prefix")


def toy_rows():
    # One raw symbol in 0..7. Accept 0..5, keep its residue modulo 3.
    # Keep the hidden processed v in the joint law to test the delegated calls.
    good = law((v, x) for v in range(3) for x in range(6) if x % 3 == v)
    bad = law(product(range(3), (6, 7)))
    fallback = law((v, v) for v in range(3))
    real, finite = [], []
    for v, a in product(range(3), range(8)):
        first = lift(a, v)
        real.append((v, a if first is None else first))
        for b in range(8):
            selected = lift(b, v) if first is None else first
            finite.append((v, v if selected is None else selected))
    p = Fraction(1, 4)
    check_mark_coupling(((v, x, fail) for v, x in good for fail in (6, 7)), p, law(real))
    require(law(real) == mixture(good, bad, p), "G0 mixture")
    check_mark_coupling(((v, x, v) for v, x in good), p*p, law(finite))
    require(law(finite) == mixture(good, fallback, p*p), "G2 mixture")
    require(law(x for _, x in real) == law(range(8)), "uniform real prefix")
    require(all(x < 6 and x % 3 == v for v, x in finite), "delegated F in G2")
    require(all(x % 3 == v for v, x in good), "delegated F in G1")
    return p, good, bad, fallback


def phase_check(good, alternate, theta, expected_coefficients):
    # Rows within each law are equiprobable pairs (processed v, raw response).
    # The answer register is a Fourier eigenstate for the high bit of raw.
    addresses = 4
    by_weight = [Fraction(0) for _ in range(addresses + 1)]
    table_count = 0
    require(len(set(good.values())) == len(set(alternate.values())) == 1, "toy weights")
    for mask in product((0, 1), repeat=addresses):
        row_sets = [alternate if bit else good for bit in mask]
        numerator = count = 0
        for table in product(*row_sets):
            rows = [x for _, x in table]
            numerator += sum(1 if x < 4 else -1 for x in rows)**2
            count += 1
        # Project the equal superposition back on itself after one XOR query.
        by_weight[sum(mask)] += Fraction(numerator, count * addresses**2)
        table_count += count

    # Expand sum_m theta^|m| (1-theta)^(4-|m|) P(win | m).
    coefficients = [Fraction(0) for _ in range(addresses + 1)]
    for weight, mass in enumerate(by_weight):
        for j in range(addresses - weight + 1):
            coefficients[weight+j] += mass * comb(addresses-weight, j) * (-1)**j
    require(coefficients == expected_coefficients + [0, 0], "degree and coefficients")
    actual = sum(mass*theta**i*(1-theta)**(addresses-i) for i, mass in enumerate(by_weight))
    require(actual == sum(c*theta**j for j, c in enumerate(expected_coefficients)),
            "endpoint vs independently derived phase polynomial")
    require(abs(actual - coefficients[0]) <= 4*theta, "one-query Markov bound")
    return {"masks": 2**addresses, "row_tables_with_multiplicity": table_count,
            "coefficients_low_to_high": list(map(str, coefficients)),
            "density": str(theta), "win_at_zero": str(coefficients[0]), "win_at_density": str(actual)}


def exponent_interval(lo, hi):
    e = log_bin(lo)
    require(pow2(e) <= lo <= hi < pow2(e+1), "dyadic bin crosses enclosure")
    return e


def threshold(lo, hi, multiplier, nu, bits):
    tau = pow2(-bits)
    if lo >= tau:
        return {"status": "no_room"}
    require(hi < tau, "need finer additive enclosure")
    b_lo = ((tau-hi)/multiplier)**2 - nu
    b_hi = ((tau-lo)/multiplier)**2 - nu
    require(b_lo > 0, "no positive threshold")
    e = exponent_interval(b_lo, b_hi)
    require(multiplier**2*(pow2(e)+nu) <= (tau-hi)**2, "forward sufficient check")
    scale = 2**24
    remaining = (tau-hi)*scale//tau
    require(remaining == (tau-lo)*scale//tau, "remainder interval")
    return {"status": "conditional_room", "sufficient_Sigma": f"2^{e}",
            "floor_2^24_times_remaining_over_target": remaining}


def budget_rows():
    p = Fraction(*failure_fraction(9644))
    require(pow2(-258) < p < pow2(-257), "unchanged exhaustion probability")
    nu = Fraction(3**(77*256), 3329**(39*256))
    size = 3329**512
    iota = Fraction(size*(size-1), 2*9**(36*256))
    delta_upper = 6144*scalar_tails()[1]
    root_lo, root_hi = sqrt_bounds(3*iota)
    p_lo, p_hi = sqrt_bounds(p)
    result = []
    for r, h, d, targets in [(1, 1, 1, [96, 128]), (2**32, 2**20, 2**20, [64, 128])]:
        t = r + 2*(d+1)
        q1, q2, q3 = 2*r+4*h, 2*r+2*h+1, h+d+1
        k = 2*(1+2*q1)
        common = (4*q2+1)*delta_upper*(q2+d) + Fraction(4*q3, 3329**256) + 2*iota
        base_lo, base_hi = common + (q2+d)*root_lo, common + (q2+d)*root_hi
        if r == 2**32:
            require(base_lo > pow2(-128), "#41 alone exhausts the large-budget 2^-128 target")
        old1_lo, old1_hi = 4*t*p_lo, 4*t*p_hi
        old2 = 4*r*p
        new1, new2 = 8*t**2*p, 8*r**2*p**2
        require(new1 < old1_lo and new2 < old2, "strict improvement at both transitions")
        row = {"qR_qH_qD": [r, h, d], "T_R": t, "Q1_Q2_Q3": [q1, q2, q3], "K": k}
        for name, first_lo, first_hi, second in [
                ("original", old1_lo, old1_hi, old2), ("polynomial", new1, new1, new2)]:
            extra_lo, extra_hi = first_lo + second, first_hi + second
            lo, hi = base_lo + extra_lo, base_hi + extra_hi
            row[name] = {"floor_log2_transition_terms": [exponent_interval(first_lo, first_hi),
                                                          log_bin(second)],
                         "floor_log2_sum_of_transitions": exponent_interval(extra_lo, extra_hi),
                         "floor_log2_non_MLWE_total": exponent_interval(lo, hi),
                         "targets": {f"2^-{bits}": threshold(lo, hi, k, nu, bits) for bits in targets}}
        result.append(row)
    return result


def main():
    p, good, bad, fallback = toy_rows()
    third = Fraction(1, 3)
    toy = {"G1_to_G0": phase_check(good, bad, p, [third, -2*third, 4*third]),
           "G1_to_G2": phase_check(good, fallback, p*p, [third, third, third])}
    print(json.dumps({"tail_length": 9644, "toy": toy, "budgets": budget_rows()}, indent=2))


if __name__ == "__main__":
    main()
