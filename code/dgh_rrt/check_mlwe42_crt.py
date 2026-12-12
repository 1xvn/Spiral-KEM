"""Exact CRT checks for the 42-row model. Standard library, Python 3.10+."""
from collections import Counter
from fractions import Fraction
from itertools import product
import json
from math import comb, isqrt, prod


C1 = {-1: 1, 0: 2, 1: 1}
U9 = {j: 1 for j in range(-4, 5)}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def toy_crt(v):
    """Remainders of v modulo X^2-5 and X^2+5 over F13."""
    a, b, c, d = v
    return ((a + 5*c) % 13, (b + 5*d) % 13), ((a - 5*c) % 13, (b - 5*d) % 13)


def toy_law(law):
    # Generate the source probabilities in the power basis.
    weights = Counter()
    for v in product(law, repeat=4):
        weights[toy_crt(v)] += prod(law[c] for c in v)
    total = sum(law.values())**4
    require(sum(weights.values()) == total and len(weights) == len(law)**4, "pushforward")
    left, right = Counter(), Counter()
    for (a, b), w in weights.items():
        left[a] += w
        right[b] += w
    # Independently reconstruct coefficients for every possible output cell.
    residues = list(product(range(13), repeat=2))
    mass = {i % 13: w for i, w in law.items()}
    tv_twice = 0
    for a, b in product(residues, repeat=2):
        v = tuple((i+j)*pow(2, -1, 13) % 13 for i, j in zip(a, b))
        v += tuple((i-j)*pow(10, -1, 13) % 13 for i, j in zip(a, b))
        require(toy_crt(v) == (a, b), "inverse CRT")
        require(weights[a, b] == prod(mass.get(i, 0) for i in v), "joint cell")
        tv_twice += abs(weights[a, b] * total - left[a] * right[b])
    tv = Fraction(tv_twice, 2*total**2)
    require((tv == 0) == (len(law) == 13), "independence control")
    zero = (0, 0)
    one = (1, 0)
    return {"total_weight": total, "inverse_cells_checked": 13**4,
            "joint_support": len(weights), "marginal_supports": [len(left), len(right)],
            "P_first_zero": str(Fraction(left[zero], total)),
            "P_second_one": str(Fraction(right[one], total)),
            "P_zero_one_joint": str(Fraction(weights[zero, one], total)),
            "P_zero_one_product": str(Fraction(left[zero]*right[one], total**2)),
            "TV_joint_vs_product": str(tv)}


def mul(a, b, q):
    """Negacyclic product for the small degree/rank change."""
    n = len(a)
    out = [0]*n
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            out[(i+j) % n] += (1 if i+j < n else -1)*x*y
    return tuple(x % q for x in out)


def toy_projection():
    # A source in F13[Y]/(Y^8+1) splits into a0(X)+Y*a1(X), X=Y^2.
    # Check both selectors on all basis pairs, hence their bilinear maps.
    x = (0, 1, 0, 0)
    basis = [tuple(int(i == j) for j in range(8)) for i in range(8)]
    for a, s in product(basis, repeat=2):
        actual = mul(a, s, 13)
        a0, a1 = a[::2], a[1::2]
        for parity, row in enumerate(((a0, mul(x, a1, 13)), (a1, a0))):
            u = mul(row[0], s[::2], 13)
            v = mul(row[1], s[1::2], 13)
            require(actual[parity::2] == tuple((i+j) % 13 for i, j in zip(u, v)),
                    "selected signal")
    require(len({mul(x, v, 13) for v in product(range(13), repeat=4)}) == 13**4,
            "multiplication by X")
    # The even/odd coefficient laws are deliberately different in this source.
    even, odd = Counter(), Counter()
    for u in product(C1, repeat=4):
        w = prod(C1[i] for i in u)
        for v in product(U9, repeat=4):
            err = tuple(c for pair in zip(u, v) for c in pair)
            even[err[::2]] += w
            odd[err[1::2]] += w
    require(len(even) == 3**4 and all(n == 9**4 * prod(C1[i] for i in u)
                                      for u, n in even.items()), "even noise")
    require(len(odd) == 9**4 and set(odd.values()) == {4**4}, "odd noise")
    return {"basis_pairs_per_selector": len(basis)**2, "X_permutation_checked": 13**4,
            "noise_support_enumerated": 3**4 * 9**4, "selected_supports": [len(even), len(odd)]}


def full_law(q, root, law, bits):
    # Exact law of the constant component of one F_{q^2} residue.
    counts = [1] + [0]*(q-1)
    for i in range(128):
        updated = [0]*q
        r = pow(root, i, q)
        for x, w in law.items():
            shift = r*x % q
            for j, n in enumerate(counts):
                updated[(j+shift) % q] += w*n
        counts = updated
    den = sum(law.values())**128
    require(sum(counts) == den and min(counts) > 0, "marginal mass and support")
    pmax = Fraction(max(counts), den)
    # Under the surrogate product law there are 256 independent F_q scalars.
    upper = (len(law)*pmax)**256
    require(upper < Fraction(1, 2**bits), "product support upper bound")
    tv = Fraction(sum(abs(q*n - den) for n in counts), 2*q*den)
    return {"scalar_denominator": str(den), "scalar_min_count": str(min(counts)),
            "scalar_max_count": str(max(counts)), "scalar_TV_vs_uniform": str(tv),
            "joint_support": f"{len(law)}^256", "product_support": f"{q}^256",
            "product_mass_on_true_support_below": f"2^-{bits}"}


def main():
    require(pow(5, 2, 13) == 12 and all(pow(r, 6, 13) == 12 for r in (5, 8)),
            "toy factors")
    q, z = 3329, 17
    require(all(q % i for i in range(2, isqrt(q)+1)), "prime")
    roots = [pow(z, j, q) for j in range(1, 256, 2)]
    require(len(set(roots)) == 128 and all(pow(r, 128, q) == q-1 and
            pow(r, (q-1)//2, q) == q-1 for r in roots), "quadratic factors")
    require(all(len({j*i % 128 for i in range(128)}) == 128 for j in range(1, 256, 2)),
            "signed permutations")
    # Probability that just the prescribed six rows lie in {-1,0,1}^256.
    desired = (1 - Fraction(1, 3**256))**36
    symmetric_max = Fraction(1, comb(42, 6))
    require(desired - symmetric_max > Fraction(9999998, 10**7), "exchangeability gap")
    print(json.dumps({
        "toy_F13_X4_plus_1": {name: toy_law(law) for name, law in
                              (("uniform", dict.fromkeys(range(13), 1)), ("CBD1", C1), ("U9", U9))},
        "toy_extension": toy_projection(),
        "full": {"q": q, "n": 256, "root": z, "quadratic_factors": len(roots),
                 "CBD1": full_law(q, z, C1, 2589), "U9": full_law(q, z, U9, 2183)},
        "latent_exchangeability": {"symmetric_max": str(symmetric_max),
                                   "TV_lower_strict": "9999998/10000000"},
    }, indent=2))


if __name__ == "__main__":
    main()
