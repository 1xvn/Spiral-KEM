"""Public full-size fixtures for the m0=6 quotient observation and class decoder."""

import json
import random

import dgh_rrt as d


SEED = 20261203
LEFT, WIDTH = 6, d.H * d.ELL


def uniform(rng):
    return tuple(rng.randrange(d.Q) for _ in range(d.N))


def cbd(rng, eta):
    return tuple(rng.getrandbits(eta).bit_count() - rng.getrandbits(eta).bit_count()
                 for _ in range(d.N))


def key(rng):
    a0 = tuple(tuple(d.ONE if i == j else d.ZERO for j in range(d.H))
               + tuple(uniform(rng) for _ in range(d.H)) for i in range(d.H))
    t = tuple(tuple(cbd(rng, 2) for _ in range(WIDTH)) for _ in range(LEFT))
    a, s = d.public_and_trapdoor(a0, t)
    check(d.matmul(a, s) == d.gadget(), "AS=G")
    return a, t


def check(ok, label):
    if not ok:
        raise AssertionError(label)


def add_multiple(vector, direction, scalar):
    return tuple(d.add(v, d.mul(f, scalar)) for v, f in zip(vector, direction, strict=True))


def project(y, direction):
    return tuple(d.sub(v, d.mul(f, y[0])) for v, f in zip(y[1:], direction[1:], strict=True))


def lift(x):
    return (d.ZERO,) + x


def measure(t, y):
    left = d.matvec(d.transpose(t), y[:LEFT])
    return tuple(d.add(v, r) for v, r in zip(left, y[LEFT:], strict=True))


def decode_class(measurements):
    # The first 12 coordinates vary under a change of lift.
    return tuple(tuple(d.decode_interval(obs) for obs in
                       zip(*measurements[i:i + d.ELL], strict=True))
                 for i in (d.ELL, 2 * d.ELL))


def force_error(t, target):
    """Use in-support e0 to attain target at coefficient 0 of column ELL."""
    left = [[0] * d.N for _ in range(LEFT)]
    remaining = abs(target)
    for row in range(LEFT):
        for i, a in enumerate(t[row][d.ELL]):
            # Coefficient zero in a negacyclic product includes -t[i]*e[n-i] at i>0.
            weight = -a if i else a
            if 0 < abs(weight) <= remaining:
                left[row][-i % d.N] = (1 if weight * target > 0 else -1)
                remaining -= abs(weight)
            if remaining == 0:
                return tuple(tuple(poly) for poly in left) + (d.ZERO,) * WIDTH
    raise AssertionError("fixture key cannot attain requested error")


def run_case(label, a, packed, t, rng, error, target=None):
    z = tuple(uniform(rng) for _ in range(d.H))
    if target is not None:
        # Force a crossing of the canonical residue boundary at the measured coordinate.
        z = (z[0], ((d.Q - 1 if target > 0 else 0),) + z[1][1:], z[2])
    w = uniform(rng)
    y0 = d.forward(packed, z, error[:LEFT], error[LEFT:])
    f = a[0]
    check(f[0] == d.ONE, "unit pivot")
    y = add_multiple(y0, f, w)
    x = project(y, f)
    check(add_multiple(lift(x), f, y[0]) == y, "recover actual lift")
    fresh = uniform(rng)
    check(project(add_multiple(lift(x), f, fresh), f) == x, "public rerandomized lift")

    z_other = (d.add(z[0], uniform(rng)),) + z[1:]
    y_other = add_multiple(d.forward(packed, z_other, error[:LEFT], error[LEFT:]), f, uniform(rng))
    check(project(y_other, f) == x, "change representative and mask")

    measurements = measure(t, lift(x))
    effective = measure(t, error)
    # S^T(y - f*y[0]) = G^T(z + (w-y[0],0,0)) + E.
    reduced = (d.sub(d.add(z[0], w), y[0]),) + z[1:]
    signal = d.matvec(d.transpose(d.gadget()), reduced)
    expected = tuple(d.add(v, e) for v, e in zip(signal, effective, strict=True))
    check(measurements == expected, "all 36 gadget polynomials")
    centered = [min(c, d.Q - c) for poly in effective[d.ELL:] for c in poly]
    outcome = "exact"
    try:
        answer = decode_class(measurements)
    except ValueError as exc:
        outcome = f"rejected: {exc}"
    else:
        if answer != z[1:]:
            outcome = "different_class"
    if target is None or abs(target) <= d.BOUND:
        check(max(centered) <= d.BOUND and outcome == "exact", label)
    else:
        check(outcome == "rejected: no unique compatible interval lift", label)
    result = {"case": label, "max_abs_last_24": max(centered), "outcome": outcome}
    if target is not None:
        value = effective[d.ELL][0]
        check(value == target % d.Q, "constructed target")
        raw = z[1][0] + target
        check(not 0 <= raw < d.Q and measurements[d.ELL][0] == raw % d.Q, "wrap")
        result.update(target=target, base=z[1][0], residue=raw % d.Q)
    return result


def main():
    rng = random.Random(SEED)
    a, t = key(rng)
    packed = d.prepare_public_matrix(a)
    cases = [run_case("noiseless", a, packed, t, rng, (d.ZERO,) * (LEFT + WIDTH))]
    for trial in range(3):
        error = (tuple(cbd(rng, 1) for _ in range(LEFT))
                 + tuple(tuple(rng.randint(-4, 4) for _ in range(d.N)) for _ in range(WIDTH)))
        cases.append(run_case(f"sampled-{trial + 1}", a, packed, t, rng, error))
    for target in (-416, 416, 417):
        cases.append(run_case(f"constructed-{target:+d}", a, packed, t, rng,
                              force_error(t, target), target))
    print(json.dumps({"seed": SEED, "dense_keys": 1, "AS_equals_G": True,
                      "gadget_coefficients_checked_per_case": WIDTH * d.N,
                      "cases": cases}, indent=2))


if __name__ == "__main__":
    main()
