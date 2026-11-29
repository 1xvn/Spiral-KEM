"""DGH-RRT correctness prototype for b=D and Psi=I. All coefficients are integers."""

from dataclasses import dataclass

N, Q, H, ELL = 256, 3329, 3, 12
BOUND = 416
ZERO = (0,) * N
ONE = (1,) + (0,) * (N - 1)


def add_d(a, b):
    return tuple(x + y for x, y in zip(a, b, strict=True))


def pi(chain):
    """Coordinate reduction D^r -> R^r in the power basis, for r=1,3,4."""
    if any(len(poly) != N for poly in chain):
        raise ValueError("expected 256 power-basis coefficients")
    return tuple(tuple(x % Q for x in poly) for poly in chain)


def boundary2(w):
    a, b, c = w
    return a, tuple(Q * x for x in b), tuple(Q * x for x in c), ZERO


def boundary1(chain):
    return (chain[3],)


def theta(cycle):
    a, b, c, d = cycle
    if d != ZERO:
        raise ValueError("expected a reduced cycle")
    return a, b, c


def theta_inverse(coords):
    a, b, c = coords
    return a, b, c, ZERO


def homology_class(cycle):
    _, b, c = theta(cycle)
    return b, c


def secret_from_cycle(z, w):
    if boundary1(z) != (ZERO,):
        raise ValueError("z must be an integral cycle")
    lift = tuple(add_d(a, b) for a, b in zip(z, boundary2(w), strict=True))
    return theta(pi(lift))  # Psi = identity


def add(a, b):
    return tuple((x + y) % Q for x, y in zip(a, b, strict=True))


def sub(a, b):
    return tuple((x - y) % Q for x, y in zip(a, b, strict=True))


def mul(a, b):
    """Exact convolution followed by x^256=-1 and coefficient reduction mod q."""
    if a == ZERO or b == ZERO:
        return ZERO
    if a == ONE:
        return b
    if b == ONE:
        return a
    product = [0] * (2 * N)
    nonzero_b = [(j, y) for j, y in enumerate(b) if y]
    for i, x in enumerate(a):
        if x:
            for j, y in nonzero_b:
                product[i + j] += x * y
    return tuple((product[i] - product[N + i]) % Q for i in range(N))


def transpose(matrix):
    return tuple(zip(*matrix, strict=True))


def dot(row, column):
    total = ZERO
    for a, b in zip(row, column, strict=True):
        if a != ZERO and b != ZERO:
            total = add(total, mul(a, b))
    return total


def matvec(matrix, vector):
    return tuple(dot(row, vector) for row in matrix)


def matmul(left, right):
    columns = transpose(right)
    return tuple(tuple(dot(row, column) for column in columns) for row in left)


def gadget():
    return tuple(tuple(((1 << (j % ELL)),) + ZERO[1:] if j // ELL == i else ZERO
                       for j in range(H * ELL)) for i in range(H))


def public_and_trapdoor(a0, t):
    """Return A and S in row-major order. Inputs are matrices over R."""
    m0 = len(t)
    width = H * ELL
    if (not m0 or len(a0) != H or any(len(row) != m0 for row in a0)
            or any(len(row) != width for row in t)):
        raise ValueError("expected A0 of shape 3 x m0 and T of shape m0 x 36")
    product = matmul(a0, t)
    a = tuple(tuple(left) + tuple(sub(g, p) for g, p in zip(g_row, p_row, strict=True))
              for left, g_row, p_row in zip(a0, gadget(), product, strict=True))
    identity = tuple(tuple(ONE if i == j else ZERO for j in range(width)) for i in range(width))
    return a, tuple(t) + identity


def forward(a, s, e0, e1):
    if len(e1) != H * ELL:
        raise ValueError("expected 36 gadget errors")
    noise = tuple(e0) + tuple(e1)
    return tuple(add(v, e) for v, e in zip(matvec(transpose(a), s), noise, strict=True))


def ceil_div(value, divisor):
    return -((-value) // divisor)


def decode_interval(observations):
    """Intersect the 12 lifted modular measurement intervals for one coefficient."""
    if len(observations) != ELL:
        raise ValueError("expected 12 gadget coordinates")
    if any(not 0 <= y < Q for y in observations):
        raise ValueError("expected canonical gadget coordinates")
    lo, hi = observations[-1] - BOUND, observations[-1] + BOUND
    for j in range(ELL - 2, -1, -1):
        a, b = observations[j] - BOUND, observations[j] + BOUND
        k_min = ceil_div(2 * a - hi, Q)
        k_max = (2 * b - lo) // Q
        if k_min != k_max:
            raise ValueError("no unique compatible interval lift")
        shift = k_min * Q
        lo, hi = max(a, ceil_div(lo + shift, 2)), min(b, (hi + shift) // 2)
        if lo > hi:
            raise ValueError("no compatible integer in the interval")
    if lo != hi:
        raise ValueError("gadget coordinates did not determine one residue")
    return lo % Q


@dataclass(frozen=True)
class Recovered:
    secret: tuple
    reduced_cycle: tuple
    homology: tuple


def recover(trapdoor, ciphertext):
    measurements = matvec(transpose(trapdoor), ciphertext)
    if len(measurements) != H * ELL:
        raise ValueError("expected three blocks of twelve measurements")
    s = tuple(tuple(decode_interval(values) for values in
                    zip(*measurements[start:start + ELL], strict=True))
              for start in range(0, H * ELL, ELL))
    cycle = theta_inverse(s)  # Psi inverse = identity
    return Recovered(s, cycle, homology_class(cycle))
