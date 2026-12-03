"""Exhaustive n=1 gadget control and exact n=256 marginal noise bounds.

Run with Python 3.10+ and the standard library. Probabilities average over
independently sampled keys and encryption coins. The full joint class failure
probability is bounded without assuming independence across coordinates.
"""
from fractions import Fraction
from itertools import product
from math import comb, prod


def decode(observed, q, bound):
    """Integer interval decoder for the powers-of-two gadget, or None."""
    lo, hi = observed[-1] - bound, observed[-1] + bound
    for value in reversed(observed[:-1]):
        left, right = value - bound, value + bound
        first = -((hi - 2 * left) // q)
        last = (2 * right - lo) // q
        if first != last:
            return None
        shift = first * q
        lo = max(left, -((-lo - shift) // 2))
        hi = min(right, (hi + shift) // 2)
        if lo > hi:
            return None
    return lo % q if lo == hi else None


def centered(value, q):
    return (value + q // 2) % q - q // 2


def small_check(q=17, ell=5, bound=2):
    assert 6 * bound < q and 2 * bound < 2 ** (ell - 1)
    gadget = [pow(2, j, q) for j in range(ell)]
    accepted = set()
    for secret in range(q):
        for errors in product(range(-bound, bound + 1), repeat=ell):
            y = tuple((g * secret + z) % q for g, z in zip(gadget, errors))
            assert y not in accepted and decode(y, q, bound) == secret
            accepted.add(y)
    for y in product(range(q), repeat=ell):
        assert (decode(y, q, bound) is not None) == (y in accepted)

    # Given K nonzero CBD1 input errors, independent trapdoor columns
    # contribute Binomial(4K, 1/2)-2K, each plus its own U[-4,4].
    good = silent = reject = marginal = Fraction()
    for k in range(7):
        weight = Fraction(comb(6, k), 64)
        mass = [0] * q
        for i in range(4 * k + 1):
            for u in range(-4, 5):
                mass[(i - 2 * k + u) % q] += comb(4 * k, i)
        total = sum(mass)
        windows = [Fraction(sum(m for r, m in enumerate(mass)
                                if abs(centered(r - t, q)) <= bound), total)
                   for t in range(q)]
        # True scalar zero suffices by translation. Each d gives a disjoint
        # decoding region. Both retained scalars share K.
        answers = [prod(windows[(g * d) % q] for g in gadget) for d in range(q)]
        correct_pair = answers[0] ** 2
        any_pair = sum(answers) ** 2
        marginal += weight * (1 - windows[0])
        good += weight * correct_pair
        silent += weight * (any_pair - correct_pair)
        reject += weight * (1 - any_pair)
    assert good + silent + reject == 1
    return len(accepted), marginal, good, silent, reject


def scalar_tails(n=256, q=3329, bound=416):
    """Exact absolute-integer and centered-mod-q out-of-window probabilities."""
    m = 6 * n
    # Coefficients of X+2 for a single signed product CBD2 * CBD1,
    # scaled by 32. Signs from negacyclic folding preserve this law.
    weights = [1, 4, 22, 4, 1]
    coefficients = [1]
    for i in range(1, 4 * m + 1):
        # For P(x)^m = C(x), P C' = m P' C and P(0)=1.
        value = sum(((m + 1) * j - i) * weights[j] * coefficients[i - j]
                    for j in range(1, min(4, i) + 1))
        assert value % i == 0
        coefficients.append(value // i)
    assert sum(coefficients) == 32 ** m
    integer = modular = 0
    for i, weight in enumerate(coefficients):
        for u in range(-4, 5):
            error = i - 2 * m + u
            if abs(error) > bound:
                integer += weight
            if abs(centered(error, q)) > bound:
                modular += weight
    denominator = 9 * 32 ** m
    return Fraction(integer, denominator), Fraction(modular, denominator)


if __name__ == '__main__':
    accepted, marginal, good, silent, reject = small_check()
    assert accepted == 53125 and marginal == Fraction(2255288551, 4831838208)
    print('toy ambient, accepted, rejected:', 17 ** 5, accepted, 17 ** 5 - accepted)
    print('toy exact scalar tail:', marginal)
    print('toy correct, silent error, rejection:', *(float(p) for p in (good, silent, reject)))
    integer, modular = scalar_tails()
    t = Fraction(5, 3)
    moment = sum(w * t**(j - 2) for j, w in enumerate((1, 4, 22, 4, 1))) / 32
    assert moment == Fraction(481, 450)
    assert 0 < modular < integer <= 2 * moment**1536 / t**413
    assert 6144 * modular < Fraction(1, 2 ** 149)
    print('full single integer tail:', float(integer))
    print('full modular single, one scalar (12), class (6144) upper bounds:',
          *(float(k * modular) for k in (1, 12, 6144)))
    print('exact comparison: 6144 * modular tail < 2^-149')
