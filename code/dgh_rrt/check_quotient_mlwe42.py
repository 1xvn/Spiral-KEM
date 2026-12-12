"""Exact small games and advantage budget for the 42-row mixed MLWE reduction."""
from collections import Counter
from fractions import Fraction
from functools import lru_cache
from itertools import product
import json
from math import isqrt, prod
from pathlib import Path

from check_mlwe_advantage_budget import pow2, require


# Multiplicities come from the source's fair bits. Targets use separate tables.
C1 = tuple(a - b for a, b in product(range(2), repeat=2))
U9 = tuple(range(-4, 5))
TARGET_C1 = {-1: 1, 0: 2, 1: 1}
TARGET_C2 = {-2: 1, -1: 4, 0: 6, 1: 4, 2: 1}


def dot(x, y):
    return sum(a * b for a, b in zip(x, y, strict=True))


def target(q, rank, rows):
    """Direct joint weights for (matrix, short-secret response), no pivot."""
    laws = ([TARGET_C2] * 3 if rank == 2 else
            [TARGET_C1, TARGET_C1, {i: 1 for i in range(-4, 5)}])
    weights = Counter()
    for values in product(*laws):
        n = prod(law[v] for law, v in zip(laws, values, strict=True))
        for matrix in product(rows, repeat=3 - rank):
            y = tuple((dot(row, values[:rank]) + e) % q
                      for row, e in zip(matrix, values[rank:], strict=True))
            weights[matrix, y] += n
    return weights


def source_row(q, rows, added_column, noise):
    """Condition on the public row and shared secrets. Enumerate both worlds."""
    real, fake = {}, {}
    for row in rows:
        a = row[0]
        real[row] = []
        fake[row] = []
        for secret in rows:
            s = secret[0]
            shifts = [row[1] * secret[1] + v for v in C1] if added_column else [0]
            r = Counter((a*s + e + u) % q for e in noise for u in shifts)
            f = Counter((b + u) % q for b in range(q) for u in shifts)
            if added_column:
                center = dot(row, secret)
                require(r == Counter({(center + e) % q: n for e, n in TARGET_C2.items()}),
                        "rank extension or CBD1 convolution")
            require(all(f[b] == len(shifts) for b in range(q)), "translated uniform row")
            real[row].append(tuple(r[i] for i in range(q)))
            fake[row].append(tuple(f[i] for i in range(q)))
    return real, fake


@lru_cache(maxsize=2048)
def outer(x, y, z):
    return tuple(a * b * c for a in x for b in y for c in z)


def joint(tables, matrix):
    # Form the product BEFORE averaging over the one shared secret.
    rows = [table[row] for table, row in zip(tables, matrix, strict=True)]
    tensors = [outer(*conditional) for conditional in zip(*rows, strict=True)]
    return tuple(map(sum, zip(*tensors, strict=True)))


def toy(q, added_column):
    """Four scalar source rows (C1,C1,C1,U9), one uniform secret."""
    rank = 2 if added_column else 1
    rows = list(product(range(q), repeat=rank))
    # Discard the tail for key, or the first C1 row for class. Each marginal
    # integrates to one at every fixed source secret, also in the uniform game.
    source = (C1, C1, C1, U9)
    noises = source[:3] if added_column else source[1:]
    laws = [source_row(q, rows, added_column, noise) for noise in noises]
    real_tables, fake_tables = zip(*laws, strict=True)
    expected = target(q, rank, rows)
    expected_mass = sum(expected.values())
    bins = q ** ((rank + 1) * (3 - rank))
    triples = list(product(range(q), repeat=3))
    zero = (((0,) * rank,) * (3 - rank), (0,) * (3 - rank))
    good = bad = hits = fake_hits = 0
    # Per public 3-row matrix. Include original and added secrets and fresh bits.
    fresh = 4**3 if added_column else 1
    mass = len(rows) * prod(map(len, noises)) * fresh
    fake_mass = len(rows) * q**3 * fresh
    for pivot in product(rows, repeat=rank):
        # Solve w*pivot = -row by enumeration, testing bijectivity directly.
        columns = tuple(zip(*pivot, strict=True))
        solve = {tuple(-dot(w, col) % q for col in columns): w for w in rows}
        if len(solve) != len(rows):
            bad += 1
            continue  # always output 0 for this whole fiber
        good += 1
        real, fake = Counter(), Counter()
        for rest in product(rows, repeat=3 - rank):
            m = tuple(solve[row] for row in rest)
            matrix = pivot + rest
            r = joint(real_tables, matrix)
            f = joint(fake_tables, matrix)
            require(sum(r) == mass and sum(f) == fake_mass, "source normalization")
            for b, nr, nf in zip(triples, r, f, strict=True):
                if added_column:
                    y = ((b[2] + m[0][0]*b[0] + m[0][1]*b[1]) % q,)
                else:
                    y = ((b[1] + m[0][0]*b[0]) % q, (b[2] + m[1][0]*b[0]) % q)
                real[m, y] += nr
                fake[m, y] += nf
        # Check all bins, including target zeros, at each individual pivot.
        total = len(rows)**(3 - rank) * mass
        require(len(real) == bins and sum(real.values()) == total, "real support")
        require(all(n * expected_mass == expected[k] * total for k, n in real.items()),
                "real joint distribution")
        require(len(fake) == bins and all(n * bins == len(rows)**(3 - rank) * fake_mass
                                           for n in fake.values()),
                "uniform joint distribution")
        hits += real[zero]
        fake_hits += fake[zero]

    gamma = Fraction(good, good + bad)
    require(good + bad == q**(rank**2) and gamma == gl(q, rank), "pivot count")
    all_real, all_fake = len(rows)**3 * mass, len(rows)**3 * fake_mass
    abort_r = Fraction(bad * len(rows)**(3 - rank) * mass, all_real)
    abort_f = Fraction(bad * len(rows)**(3 - rank) * fake_mass, all_fake)
    require(abort_r == abort_f == 1 - gamma, "abort law")
    gap = Fraction(expected[zero], expected_mass) - Fraction(1, bins)
    reduced = Fraction(hits, all_real) - Fraction(fake_hits, all_fake)
    require(reduced == gamma * gap and gap > 0, "zero event with abort")
    return {"field": q, "path": "key" if added_column else "class",
            "pivot_rank": rank, "invertible": good, "singular": bad,
            "abort_real": str(abort_r), "abort_uniform": str(abort_f),
            "joint_bins_per_good_pivot_per_world": bins,
            "real_and_uniform_mismatches": 0, "target_zero_event_gap": str(gap),
            "source_zero_event_gap": str(reduced)}


def gl(h, rank):
    return prod(1 - Fraction(1, h**i) for i in range(1, rank + 1))


def floor_decimal(value, places):
    scaled = value * 10**places // 1
    a, b = divmod(scaled, 10**places)
    return f"{a}.{b:0{places}d}"


def budget():
    q = 3329
    require(all(q % i for i in range(2, isqrt(q) + 1)), "q prime")
    require(q % 512 == 257 and pow(q, 2, 512) == 1, "CRT factor degree")
    h = q**2
    g2, g3 = (gl(h, d)**128 for d in (2, 3))
    require(g3 == g2 * (1 - Fraction(1, h**3))**128 < g2, "pivot probabilities")
    loss = 36/g3 + 1/g2
    limit = pow2(-328) / loss
    require(limit == pow2(-328) * g2 * g3 / (36*g2 + g3), "exact threshold")
    require(37 < loss < 38, "loss interval")
    require(loss * pow2(-334) < pow2(-328) < loss * pow2(-333), "dyadic bracket")

    # Optional worst-case finite-coin implementation for the seven extra
    # uniform polynomials. Return 0 if any coefficient exhausted its draws.
    abort_upper = 7 * 256 * Fraction(767, 4096)**160
    require(abort_upper < pow2(-370), "finite uniform sampler")
    capped_loss = 36 / (g3 * (1 - pow2(-370))) + 1/g2
    require(capped_loss * pow2(-334) < pow2(-328), "capped sampler budget")

    # Check the sufficient budget against the outward upper endpoint in #48.
    source = Path(__file__).parent / "evidence/quotient_radius/check.json"
    sweep = json.loads(source.read_text(encoding="utf-8"))["sweep"]
    r, h_queries, dec = 2**32, 2**20, 2**20
    k = 2 * (1 + 2*(2*r + 4*h_queries))
    require(sweep["qR_qH_qD"] == [r, h_queries, dec] and sweep["K"] == k
            and sweep["selected_B"] == 475 and sweep["bounds_checked"] == 139, "#48 model")
    entry = sweep["radii"]["475"]
    floor = entry["floor_1e9_times_non_MLWE_over_cutoff"]
    require(floor == 997876684 and entry["target_2^-128"]["sufficient_Sigma"] == "2^-328",
            "#48 additive term or budget")
    remaining = pow2(-128) - Fraction(floor + 1, 10**9) * pow2(-129)
    nu = Fraction(3**(77*256), q**(39*256))
    require(remaining > 0 and k**2 * (pow2(-328) + nu) <= remaining**2, "raw-XOF target")
    return {"q": q, "n": 256, "CRT_fields": 128, "field_size": h,
            "floor_24_places": {"gamma2": floor_decimal(g2, 24),
                                "gamma3": floor_decimal(g3, 24),
                                "loss_36_over_gamma3_plus_1_over_gamma2": floor_decimal(loss, 24),
                                "limit_times_2^334": floor_decimal(limit * 2**334, 24),
                                "limit_times_10^101": floor_decimal(limit * 10**101, 24)},
            "model": "raw ideal XOF", "qR_qH_qD": [r, h_queries, dec], "B": 475, "K": k,
            "sufficient_Sigma": "2^-328", "limit": "2^-328 / (36/gamma3 + 1/gamma2)",
            "2^-334_suffices": True, "2^-333_exceeds_Sigma_budget": True,
            "optional_key_uniform_sampler": {"trials_per_coefficient": 160,
                                              "abort_below": "2^-370", "2^-334_suffices": True},
            "a42_hardness": "unestablished"}


if __name__ == "__main__":
    checks = [toy(5, True), toy(5, False), toy(11, False)]
    print(json.dumps({"toy": checks, "budget": budget()}, indent=2))
