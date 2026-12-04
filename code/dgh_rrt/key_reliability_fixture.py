"""Exact centered marginal tails for the public PR #39 key, conditional on T."""

from fractions import Fraction
from math import comb, log2
import json
import random

from check_quotient_bounds import centered
import dgh_rrt as d
from quotient_secret_experiment import LEFT, SEED, WIDTH, key


def product_counts(ones, twos):
    """Coefficients of C=(1+x)^(2*ones) (1+x^2)^(2*twos).

    With a=2*ones and b=2*twos, multiply C'/C by (1+x)(1+x^2)
    to get a + 2*b*x + (a+2*b)*x^2. Compare successive coefficients.
    """
    a, b = 2 * ones, 2 * twos
    counts = [1]
    for i in range(1, a + 2 * b + 1):
        value = (a - i + 1) * counts[i - 1]
        if i >= 2:
            value += (2 * b - i + 2) * counts[i - 2]
        if i >= 3:
            value += (a + 2 * b - i + 3) * counts[i - 3]
        coefficient, remainder = divmod(value, i)
        if remainder or coefficient < 0:
            raise ArithmeticError("invalid polynomial coefficient")
        counts.append(coefficient)
    if sum(counts) != 2 ** (a + b) or counts != counts[::-1]:
        raise ArithmeticError("invalid mass or symmetry")
    return counts


def centered_tail(ones, twos):
    counts = product_counts(ones, twos)
    shift = ones + 2 * twos
    outside = 0
    for i, count in enumerate(counts):
        for right_error in range(-4, 5):
            value = i - shift + right_error
            if abs(centered(value, d.Q)) > d.BOUND:
                outside += count
    return Fraction(outside, 9 * 4 ** (ones + twos))


def summary(probability):
    return {"numerator": str(probability.numerator), "denominator": str(probability.denominator),
            "approx": float(probability), "log2": log2(float(probability)) if probability else None}


def main():
    # Independent coefficient check in small cases, including zero and both weights.
    for ones, twos in ((0, 0), (1, 0), (0, 2), (3, 2)):
        oracle = [0] * (2 * ones + 4 * twos + 1)
        for i in range(2 * ones + 1):
            for j in range(2 * twos + 1):
                oracle[i + 2*j] += comb(2*ones, i) * comb(2*twos, j)
        if oracle != product_counts(ones, twos):
            raise ArithmeticError("polynomial differs from direct expansion")

    _, trapdoor = key(random.Random(SEED))
    columns = []
    total = Fraction()
    for j in range(d.ELL, WIDTH):
        absolute = [abs(x) for row in trapdoor for x in row[j]]
        if len(absolute) != LEFT * d.N or max(absolute) > 2:
            raise ValueError("unexpected fixture trapdoor")
        ones, twos = absolute.count(1), absolute.count(2)
        prob = centered_tail(ones, twos)
        total += d.N * prob
        columns.append({"j_zero_based": j, "ones": ones, "twos": twos,
                        "support_abs_max": ones + 2 * twos + 4,
                        "centered_tail": summary(prob)})
    per_use = min(Fraction(1), total)
    uses = 2 ** 20
    print(json.dumps({"seed": SEED, "degree": d.N, "q": d.Q, "radius": d.BOUND,
                      "columns": columns, "class_union_upper": summary(per_use),
                      "uses": uses, "any_failure_union_upper": summary(min(1, uses * per_use))},
                     indent=2))


if __name__ == "__main__":
    main()
