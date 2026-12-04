"""Exhaustive scaled fixed-key and repeat checks. Python standard library.

n=1, q=7, two retained scalar blocks, ell=3 (1,2,4), radius B=1.
Shrink m0 from 6 to 2 and use U{-1,0,1} for fresh gadget errors.
The two CBD1 input errors are shared by all six columns; key entries
remain independent CBD2. No claim about a particular full-size key.

Each true scalar has a disjoint bounded-noise box. Exact class success
therefore means every one of the six centered residuals lies in [-1,1].
Column permutations and per-column sign reversals preserve the number
of successful noise vectors, even conditional on a fixed input error:
the final errors are iid and symmetric and the success box is symmetric.
This lets each unordered multiset of sign-canonical columns represent
all corresponding ordered, signed keys with its exact weight.
"""
from collections import Counter
from fractions import Fraction
from itertools import combinations_with_replacement, product
from math import factorial, prod

from check_quotient_bounds import decode


Q, B, ELL = 7, 1, 3
COLUMNS = 2 * ELL
CBD1 = {-1: 1, 0: 2, 1: 1}
CBD2 = {-2: 1, -1: 4, 0: 6, 1: 4, 2: 1}
FINAL = (-1, 0, 1)
SHARED = [(a, b, CBD1[a] * CBD1[b]) for a,b in product(CBD1, repeat=2)]
FINAL_VECTORS = tuple(product(FINAL, repeat=COLUMNS))
ERROR_MASS = 16 * len(FINAL_VECTORS)
KEY_MASS = 16 ** (2 * COLUMNS)


def centered(z):
    return (z + Q // 2) % Q - Q // 2


def coordinate_histogram(column):
    """Fixed column, integer conditional input/error distribution modulo q."""
    a, b = column
    counts = Counter()
    for u, v, weight in SHARED:
        for w in FINAL:
            counts[(a*u + b*v + w) % Q] += weight
    return counts


def by_counts(units, doubles):
    counts = Counter({0: 1})
    for magnitude in [1]*units + [2]*doubles + [0]*(2-units-doubles):
        updated = Counter()
        for z, frequency in counts.items():
            for bit, weight in CBD1.items():
                updated[z + magnitude*bit] += frequency * weight
        counts = updated
    mixed = Counter()
    for z, frequency in counts.items():
        for w in FINAL:
            mixed[(z+w) % Q] += frequency
    return mixed


def small_check():
    for secret in range(Q):
        for errors in product(FINAL, repeat=ELL):
            obs = tuple((2**j * secret + x) % Q for j,x in enumerate(errors))
            assert decode(obs,Q,B) == secret
    for obs in product(range(Q), repeat=ELL):
        compatible = [s for s in range(Q)
                      if all(abs(centered(y - (2**j)*s)) <= B for j,y in enumerate(obs))]
        assert (compatible[0] if compatible else None) == decode(obs,Q,B)
        assert len(compatible) <= 1

    weights = Counter()
    types = {}
    tails = {}
    for a,b in product(CBD2, repeat=2):
        canonical = max((a,b),(-a,-b))
        counts = (sum(abs(t)==1 for t in (a,b)),sum(abs(t)==2 for t in (a,b)))
        direct = coordinate_histogram((a,b))
        assert direct == by_counts(*counts)
        weights[canonical] += CBD2[a]*CBD2[b]
        types[canonical] = counts
        tails[canonical] = Fraction(sum(m for r,m in direct.items() if abs(centered(r)) > B), sum(direct.values()))

    # Each Python integer stores one bit per final error vector (3^6).
    # AND intersects actual vectors across coordinates. It never treats
    # the coordinates as independent after averaging over the shared inputs.
    masks = {}
    for j in range(COLUMNS):
        for shift in range(-4,5):
            masks[j,shift] = sum(1 << i for i,v in enumerate(FINAL_VECTORS)
                                 if abs(centered(v[j]+shift)) <= B)
    classes = sorted(weights)
    total, bad, two_any, two_both, above = 0, 0, 0, 0, 0
    threshold = Fraction(2, 3)
    n_representatives = 0
    witness_range = {}
    for key in combinations_with_replacement(classes, COLUMNS):
        n_representatives += 1
        freq = Counter(key)
        multiplicity = factorial(COLUMNS)//prod(factorial(n) for n in freq.values())
        key_mass = multiplicity * prod(weights[col] for col in key)
        success_by_input = []
        for u,v,_ in SHARED:
            mask = (1 << len(FINAL_VECTORS)) - 1
            for j,(a,b) in enumerate(key):
                mask &= masks[j,a*u+b*v]
            success_by_input.append(mask.bit_count())
        success = sum(count*shared[2] for count,shared in zip(success_by_input,SHARED))
        failed = ERROR_MASS-success
        delta = Fraction(failed,ERROR_MASS)
        marginal = [tails[col] for col in key]
        assert max(marginal) <= delta <= sum(marginal)
        # Count ordered independent error pairs on *one* key, then average.
        # An independent sum over the 9x9 shared input pairs cross-checks
        # the two-success count for every key representative.
        ss = sum(n*m*s[2]*t[2] for n,s in zip(success_by_input,SHARED)
                 for m,t in zip(success_by_input,SHARED))
        assert ss == success**2
        total += key_mass
        bad += key_mass * failed
        two_any += key_mass * (ERROR_MASS**2-ss)
        two_both += key_mass * failed**2
        if delta > threshold:
            above += key_mass
        signature = tuple(sorted(types[col] for col in key))
        lo,hi = witness_range.get(signature,(failed,failed))
        witness_range[signature] = (min(lo,failed),max(hi,failed))

    assert total == KEY_MASS
    average = Fraction(bad,total*ERROR_MASS)
    any_twice = Fraction(two_any,total*ERROR_MASS**2)
    both_twice = Fraction(two_both,total*ERROR_MASS**2)
    bad_keys = Fraction(above,total)
    assert both_twice > average**2
    assert any_twice == 2*average-both_twice
    assert any_twice <= 1-(1-average)**2 <= 2*average
    assert bad_keys <= average/threshold
    assert any_twice <= bad_keys + (1-bad_keys)*(1-(1-threshold)**2)
    differing = sum(lo != hi for lo,hi in witness_range.values())
    assert differing > 0
    print('q,n,m0,retained,ell,B:',Q,1,2,2,ELL,B)
    print('ordered key supports, key mass, representatives:',25**COLUMNS,total,n_representatives)
    print('error supports/key, error mass/key:',len(SHARED)*len(FINAL_VECTORS),ERROR_MASS)
    print('one scalar ambient, accepted:', Q**ELL, Q*(2*B+1)**ELL)
    print('conditional error marginal types:', sorted({(types[c],tails[c]) for c in classes}))
    print('mean failure:',average,float(average))
    print('bad keys > 2/3:',bad_keys,float(bad_keys),'Markov:',float(average/threshold))
    print('two uses any failure:',any_twice,float(any_twice))
    print('two uses both failures:',both_twice,float(both_twice))
    print('count signatures with distinct joint failure:',differing,'/',len(witness_range))
    for signature,(lo,hi) in witness_range.items():
        if lo != hi:
            print('example column count signature, min/max:',signature,Fraction(lo,ERROR_MASS),Fraction(hi,ERROR_MASS))
            break


if __name__ == '__main__':
    small_check()
