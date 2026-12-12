"""Exact checks for the public-key MLWE hybrid, normal form and #48 budget."""
from collections import Counter
from fractions import Fraction
from itertools import product
import json
from math import isqrt, prod
from pathlib import Path

from check_mlwe_advantage_budget import pow2, require


def gl_probability(field_size, rank):
    return prod(1 - Fraction(1, field_size**j) for j in range(1, rank + 1))


def rank_three_control():
    """Count matrices independently of the formula, including singular pivots."""
    invertible = 0
    for a, b, c, d, e, f, g, h, i in product(range(3), repeat=9):
        det = a*(e*i - f*h) - b*(d*i - f*g) + c*(d*h - e*g)
        invertible += int(det % 3 != 0)
    require(Fraction(invertible, 3**9) == gl_probability(3, 3), "GL3 count")
    return {"field": 3, "invertible": invertible, "singular": 3**9 - invertible}


def toy_tables():
    """F5[x]/(x^2+1), encoding a + b*x by a + 5*b."""
    elements = range(25)
    pairs = [(x % 5, x // 5) for x in elements]

    def encode(a, b):
        return a % 5 + 5*(b % 5)

    add = [[encode(a+c, b+d) for c, d in pairs] for a, b in pairs]
    mul = [[encode(a*c-b*d, a*d+b*c) for c, d in pairs] for a, b in pairs]
    neg = [encode(-a, -b) for a, b in pairs]
    bits = [a+b-c-d for a, b, c, d in product((0, 1), repeat=4)]
    weights = Counter(encode(a, b) for a, b in product(bits, repeat=2))
    require(len(weights) == 25 and sum(weights.values()) == 256, "CBD2 polynomial")
    return add, mul, neg, weights


def hybrid_control(conditional_hits):
    """Test all adjacent games on the event that each of 36 G_j - B_j is zero."""
    uniform = Fraction(1, len(conditional_hits))
    hits = list(conditional_hits)
    game = [sum(uniform**j * p**(36-j) for p in hits) / len(hits) for j in range(37)]
    gaps = []
    for j in range(36):
        # Besides the challenge: j uniform columns and 35-j real ones at the same M.
        others = [uniform**j * p**(35-j) for p in hits]
        real = sum(prob*p for prob, p in zip(others, hits, strict=True)) / len(hits)
        fake = sum(others)*uniform / len(hits)
        require((real, fake) == (game[j], game[j+1]), "adjacent columns")
        gaps.append(real-fake)
    require(sum(gaps) == game[0]-game[36], "telescoping")
    fresh = (sum(hits) / len(hits))**36
    require(fresh != game[0], "negative control: resampling the shared matrix")
    return {"adjacent_transitions": len(gaps), "telescopes": True,
            "shared_vs_fresh_M_distinct": True, "conditional_hit_probabilities": sorted(set(map(str, hits)))}


def toy_normal_form():
    """Exhaust rank one with two source rows and one target row."""
    add, mul, neg, weights = toy_tables()
    ring = range(len(add))
    size = len(ring)
    units = {a: mul[a].index(1) for a in ring if 1 in mul[a]}
    gamma = Fraction(len(units), size)
    require(gamma == gl_probability(5, 1)**2, "split-ring pivot probability")
    require(all(0 in mul[a][1:] for a in ring if a not in units), "zero divisors")

    # Generate the target joint law directly, with CBD2 bit-string multiplicities.
    target = Counter()
    for m, s, e in product(ring, repeat=3):
        target[m, add[mul[m][s]][e]] += weights[s]*weights[e]
    weight = sum(weights.values())**2
    require(sum(target.values()) == size*weight, "target normalization")

    real_hits = fake_hits = 0
    abort_real = abort_fake = 0
    for a in ring:
        if a not in units:
            # The algorithm outputs 0 on the entire abort fiber in both worlds.
            abort_real += size**2 * weight
            abort_fake += size**3
            continue
        real, fake = Counter(), Counter()
        for c in ring:
            m = neg[mul[c][units[a]]]
            for s in ring:
                left, right = mul[a][s], mul[c][s]
                for e0, n0 in weights.items():
                    shift = mul[m][add[left][e0]]
                    for e1, n1 in weights.items():
                        y = add[add[right][e1]][shift]
                        real[m, y] += n0*n1
            for b0, b1 in product(ring, repeat=2):
                fake[m, add[b1][mul[m][b0]]] += 1
        # Compare every pair (M,y) separately for each invertible pivot.
        require(len(real) == len(target) and all(real[k] == n*size for k, n in target.items()),
                "conditional real joint distribution")
        require(len(fake) == size**2 and set(fake.values()) == {size}, "conditional uniform law")
        real_hits += real[0, 0]
        fake_hits += fake[0, 0]

    real_total, fake_total = size**3 * weight, size**4
    require(Fraction(abort_real, real_total) == Fraction(abort_fake, fake_total) == 1-gamma,
            "same abort mass")
    gap = Fraction(target[0, 0], size*weight) - Fraction(1, size**2)
    reduced = Fraction(real_hits, real_total) - Fraction(fake_hits, fake_total)
    require(reduced == gamma*gap and gap > 0, "advantage after abort")
    hits = [Fraction(target[m, 0], weight) for m in ring]
    return {"ring": "F5[x]/(x^2+1)", "rank": 1, "units": len(units),
            "nonzero_nonunits": size-1-len(units), "zero_pivot": 1,
            "joint_bins_per_unit": size**2, "abort_probability": str(1-gamma),
            "real_weight_with_abort": real_total, "uniform_weight_with_abort": fake_total,
            "target_gap_event_M_y_zero": str(gap), "source_gap_same_test": str(reduced),
            "hybrid": hybrid_control(hits)}


def full_parameters():
    q = 3329
    require(all(q % i for i in range(2, isqrt(q)+1)), "prime")
    require(q % 512 == 257 and pow(q, 2, 512) == 1, "order 2, not fully split")
    gamma = gl_probability(q**2, 3)**128
    evidence = Path(__file__).parent / "evidence/quotient_radius/check.json"
    sweep = json.loads(evidence.read_text(encoding="utf-8"))["sweep"]
    require(sweep["selected_B"] == 475 and sweep["qR_qH_qD"] == [2**32, 2**20, 2**20],
            "wrong #48 model")
    budget = sweep["radii"]["475"]["target_2^-128"]
    require(budget["status"] == "conditional_room" and budget["sufficient_Sigma"] == "2^-328",
            "wrong #48 threshold")
    total = pow2(-328)
    epsilon2 = total/2
    key = (total-epsilon2)/36
    source = gamma*key
    require(pow2(-335) < source < key < pow2(-334), "dyadic comparison")
    require(36*source/gamma + epsilon2 == total, "exact source threshold")
    require(36*pow2(-335)/gamma + epsilon2 < total < 36*pow2(-334) + epsilon2, "rounding")
    scale = 10**18
    return {"n": 256, "q": q, "q_mod_512": q % 512, "CRT_fields": 128,
            "field_size": q**2, "floor_1e18_gamma": int(scale*gamma),
            "floor_1e18_inverse_gamma": int(scale/gamma), "floor_1e18_abort": int(scale*(1-gamma)),
            "epsilon2_share": "2^-329", "single_column_max": str(key),
            "six_row_max_over_column_max": "gamma",
            "sufficient_power_of_two_for_either": "2^-335", "2^-334_exceeds_column_share": True}


if __name__ == "__main__":
    print(json.dumps({"rank_three": rank_three_control(), "toy": toy_normal_form(),
                      "full": full_parameters()}, indent=2))
