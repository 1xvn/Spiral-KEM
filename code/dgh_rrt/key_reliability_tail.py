"""Certify tails over key generation via the joint count law of each key column.

All classifications and final bounds use integer or rational arithmetic.
Float conversion is limited to reporting. Run with Python 3.10+.
"""

from fractions import Fraction
from functools import lru_cache
from math import comb
import json

from check_quotient_bounds import scalar_tails

M = 6 * 256
N = 256
COLS = 24
TILTS = tuple(Fraction(p, q) for p, q in ((5, 4), (4, 3), (7, 5), (3, 2),
                                         (8, 5), (5, 3), (7, 4)))
# If n1 >= 512, peel off 512 independent CBD1 variables of weight +/-1.
SLAB = 512


def atom_factor(t, count):
    """Bound the geometrically weighted tilted upper tail, relative to Chernoff."""
    if count == 0:
        return Fraction(1)
    p = t / (1 + t)
    bits = 2 * count
    mode = ((bits + 1) * p).__floor__()
    atom = comb(bits, mode) * p**mode * (1 - p)**(bits - mode)
    return min(Fraction(1), atom / (1 - 1 / t))


def frontier(a, b, threshold, size=M):
    """For each j, first i in [0,size] with a**i*b**j > threshold, else size+1."""
    i = size + 1
    left = a.numerator**i * threshold.denominator
    right = a.denominator**i * threshold.numerator
    cut = []
    for _ in range(size + 1):
        while i and left * a.denominator > right * a.numerator:
            i -= 1
            left //= a.numerator
            right //= a.denominator
        cut.append(i if left > right else size + 1)
        left *= b.numerator
        right *= b.denominator
    return cut


def cutoffs(exponent, min_count):
    cuts = [0] * (M + 1)
    target = Fraction(1, (1 << exponent) * COLS * N)
    for t in TILTS:
        a = (2 + t + 1/t) / 4
        b = (2 + t*t + 1/(t*t)) / 4
        last = sum(t**u for u in range(-4, 5)) / 9
        scale = 2 * t**-417 * last * atom_factor(t, min_count)
        for j, i in enumerate(frontier(a, b, target / scale)):
            cuts[j] = max(cuts[j], i)
    return cuts


def weighted_interval(d, low, high):
    """Sum binom(d,i)*4**i*3**(d-i) on the closed interval."""
    low, high = max(low, 0), min(high, d)
    if high < low:
        return 0
    if low == 0 and high == d:
        return 7**d
    weight = comb(d, low) * 4**low * 3**(d-low)
    total = weight
    for i in range(low, high):
        weight = weight * (d-i) * 4 // ((i+1) * 3)
        total += weight
    return total


@lru_cache(maxsize=None)
def single_bad(exponent):
    """Exact probability that no tilt certifies p_j <= 2**(-exponent)/6144."""
    plain = cutoffs(exponent, 0)
    sharpened = cutoffs(exponent, SLAB)
    mass = 0
    choose_twos = 1
    for j in range(M + 1):
        d = M-j
        rare = weighted_interval(d, plain[j], SLAB-1)
        common = weighted_interval(d, max(SLAB, sharpened[j]), d)
        mass += choose_twos * (rare + common)
        choose_twos = choose_twos * d // (j+1)
    return Fraction(mass, 8**M)


def upper_bits(bound):
    """Largest b with 0 < bound <= 2**(-b), checked exactly."""
    b = bound.denominator.bit_length() - bound.numerator.bit_length()
    if bound > Fraction(1, 1 << b):
        b -= 1
    assert Fraction(1, 1 << (b+1)) < bound <= Fraction(1, 1 << b)
    return b


def upper_decimal(value, digits=8):
    """Round a probability upwards to significant decimal digits, using integers."""
    if not 0 < value <= 1:
        raise ValueError("expected a positive probability bound")
    exponent = 0
    while value < 1:
        value *= 10
        exponent -= 1
    unit = 10**(digits - 1)
    mantissa = -(-(value * unit) // 1)
    return f"{mantissa // unit}.{mantissa % unit:0{digits-1}d}e{exponent:+d}"


def repeat_upper(p, uses):
    """Bonferroni upper bracket for 1-(1-p)^uses with independent fresh coins."""
    linear = uses * p
    return min(1, linear, linear - comb(uses, 2) * p**2 + comb(uses, 3) * p**3)


def key_tail(bits, mean_upper, uses):
    """One-column union, or a two-level bound on the sum of 24 certificates."""
    direct = min(Fraction(1), COLS * single_bad(bits))
    # If all columns are <= high and at most k-1 exceed low, their sum is
    # <= the budget. Test the two indicated rational budget splits.
    best, split = direct, None
    for r, s in ((4, 2), (3, 2)):
        high, low = 2**r, Fraction(1, 2**s)
        k = int(COLS * (1 - low) // (high - low)) + 1
        assert (k-1)*high + (COLS-k+1)*low <= COLS
        large = single_bad(bits-r)
        moderate = single_bad(bits+s)
        bound = COLS * large + comb(COLS, k) * moderate**k
        if bound < best:
            best, split = bound, [r, s, k]
    tau = Fraction(1, 2**bits)
    markov = min(1, mean_upper / tau)
    return {"threshold_bits": bits, "markov": upper_decimal(markov),
            "direct_upper": upper_decimal(direct), "two_level_or_direct_upper": upper_decimal(best),
            "best_certified_bits": upper_bits(min(markov, best)), "split_r_s_k": split,
            "good_key_repeat_upper": upper_decimal(repeat_upper(tau, uses))}


def check_integer_cutoffs():
    a, b, size = Fraction(4, 3), Fraction(5, 4), 8
    for threshold in (Fraction(1, 2), a**2 * b, a**size, a**size * b**size):
        actual = frontier(a, b, threshold, size)
        for j, first in enumerate(actual):
            oracle = next((i for i in range(size + 1) if a**i * b**j > threshold), size + 1)
            assert first == oracle
    for d in range(size + 1):
        for low in range(d + 2):
            for high in range(low - 1, d + 1):
                assert weighted_interval(d, low, high) == sum(
                    comb(d, i) * 4**i * 3**(d-i) for i in range(low, high + 1))


if __name__ == "__main__":
    check_integer_cutoffs()
    _, marginal = scalar_tails()
    average_upper = COLS * N * marginal
    uses = 2**20
    rows = [key_tail(bits, average_upper, uses) for bits in (80, 100, 120, 140)]
    print(json.dumps({"uses_of_one_key": uses, "mean_class_upper": upper_decimal(average_upper),
                      "random_key_repeat_upper": upper_decimal(repeat_upper(average_upper, uses)),
                      "thresholds": rows}, indent=2))
