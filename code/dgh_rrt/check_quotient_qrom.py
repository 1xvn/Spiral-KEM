"""Classical exhaustive functional controls for the proposed quotient KEM specification.

Fixed public toy tables, not a cryptographic implementation or a quantum simulation.
Run from the repository root with python3 -B code/dgh_rrt/check_quotient_qrom.py.
"""
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
from itertools import product
import json
from random import Random

from check_quotient_bounds import decode, scalar_tails
from fractions import Fraction


Q = 3
CLASSES = tuple(product(range(Q), repeat=2))
LEFT = 4
ELL = 2
TAIL = 3 * ELL
COLUMNS = LEFT + TAIL
Z = (2, 2)
ZERO_LEFT = ((0, 0),) * LEFT
ZERO_TAIL = (0,) * TAIL


def require(condition, label):
    if not condition:
        raise AssertionError(label)


def pack(values, q):
    # Flat polynomial-major coefficient order. First coefficient occupies bits 0..11.
    if any(not 0 <= v < q for v in values):
        raise ValueError("coefficient")
    bits = sum(v << (12 * i) for i, v in enumerate(values))
    return bits.to_bytes((12 * len(values) + 7) // 8, "little")


def unpack(data, count, q):
    if len(data) != (12 * count + 7) // 8:
        raise ValueError("length")
    bits = int.from_bytes(data, "little")
    if bits >> (12 * count):
        raise ValueError("padding")
    values = tuple((bits >> (12 * i)) & 4095 for i in range(count))
    if any(v >= q for v in values):
        raise ValueError("coefficient")
    return values


def transposed_product(rows, vector):
    return tuple(sum(x * y for x, y in zip(col, vector, strict=True)) % Q
                 for col in zip(*rows, strict=True))


def public_key():
    a0 = ((1, 0, 0, 2), (0, 1, 0, 1), (0, 0, 1, 1))
    t = ((1, 0, -1, 1, 0, 1), (0, -1, 1, 1, -1, 0),
         (1, 0, 1, -1, 1, 1), (-1, 1, 0, -1, 0, 1))
    pk = []
    for i, row in enumerate(a0):
        g = tuple((1 << (j % ELL)) if j // ELL == i else 0 for j in range(TAIL))
        at = transposed_product(t, row)
        pk.append(row + tuple((x - y) % Q for x, y in zip(g, at, strict=True)))
    return tuple(pk), t


PK, T = public_key()


@dataclass(frozen=True)
class Coins:
    alpha: int
    left_bits: tuple
    tail: tuple


def project(y):
    return tuple((v - f * y[0]) % Q for f, v in zip(PK[0][1:], y[1:], strict=True))


def raw(h, coins):
    noise = tuple(a - b for a, b in coins.left_bits) + coins.tail
    signal = transposed_product(PK, (coins.alpha,) + h)
    return tuple((s + e) % Q for s, e in zip(signal, noise, strict=True))


def encryption(table, h):
    return pack(project(raw(h, table[pack(h, Q)])), Q)


def base_decode(x):
    lifted = (0,) + x
    prod = transposed_product(T, lifted[:LEFT])
    y = tuple((a + b) % Q for a, b in zip(prod, lifted[LEFT:], strict=True))
    h = tuple(decode(y[i:i + ELL], Q, 0) for i in (ELL, 2 * ELL))
    return None if None in h else h


class HashFixture:
    """A single reproducible 32-byte lookup table on ordered (h_wire, X_wire) pairs."""
    def __init__(self):
        self.last = None

    def __call__(self, h, x):
        self.last = (pack(h, Q), x)
        # An order-independent label for this fixed-width pair in the classical fixture.
        return sha256(b"quotient-toy-H" + self.last[0] + self.last[1]).digest()


def decaps(table, hash_fixture, z, wire):
    try:
        x = unpack(wire, COLUMNS - 1, Q)
    except ValueError:
        return None
    guess = base_decode(x)
    h = guess if guess is not None and encryption(table, guess) == wire else z
    return hash_fixture(h, wire)


def tables():
    rng = Random(4101)
    # Distinct entries per input. These hand-picked F tables exercise correctness and failure.
    clean = {pack(h, Q): Coins(rng.randrange(Q), ZERO_LEFT, ZERO_TAIL) for h in CLASSES}
    faulty = clean.copy()
    for h, changes in (((0, 1), (1, 0)), ((1, 0), (1, -1))):
        tail = list(ZERO_TAIL)
        tail[ELL:2 * ELL] = changes
        faulty[pack(h, Q)] = Coins(0, ZERO_LEFT, tuple(tail))
    return {"clean": clean, "faulty": faulty}


def check_table(table):
    oracle = HashFixture()
    images = {}
    class_outcomes = Counter()
    for h in CLASSES:
        wire = encryption(table, h)
        require(wire not in images, "fixed table collides")
        images[wire] = h
        encapsulated = oracle(h, wire)
        recovered = base_decode(unpack(wire, COLUMNS - 1, Q))
        kind = "exact" if recovered == h else ("reject" if recovered is None else "wrong")
        class_outcomes[kind] += 1
        key = decaps(table, oracle, Z, wire)
        selected = h if recovered == h else Z
        require(oracle.last == (pack(selected, Q), wire), "honest challenge H input")
        if recovered == h:
            require(key == encapsulated, "honest agreement")

    calls = Counter()
    for x in product(range(Q), repeat=COLUMNS - 1):
        wire = pack(x, Q)
        require(unpack(wire, len(x), Q) == x, "canonical decode")
        # Independent scalar oracle for B=0. Test the two ideal codewords by enumeration.
        ideal = []
        for b, c in CLASSES:
            signal = ((b, 2*b), (c, 2*c))
            if all((x[LEFT - 1 + j] + sum(T[i][j] * x[i - 1] for i in range(1, LEFT))
                    - signal[j // ELL - 1][j % ELL]) % Q == 0 for j in range(ELL, TAIL)):
                ideal.append((b, c))
        require(len(ideal) <= 1, "ideal codewords overlap")
        expected = ideal[0] if ideal else None
        require(base_decode(x) == expected, "base decoder")
        valid = expected is not None and images.get(wire) == expected
        branch = "agree" if valid else ("base_reject" if expected is None else "fo_mismatch")
        calls[branch] += 1
        key = decaps(table, oracle, Z, wire)
        require(oracle.last == (pack(expected if valid else Z, Q), wire), "H input")
        require(len(key) == 32 and decaps(table, oracle, Z, wire) == key, "repeat consistency")
    return {"class_outcomes": dict(class_outcomes), "distinct_images": len(images),
            "canonical_paths": dict(calls)}


def main():
    good = bytes(14)
    padding = good[:-1] + bytes([0x10])
    malformed = (good[:-1], good + b'\x00', bytes([Q]) + good[1:], padding)
    table = tables()["clean"]
    h = HashFixture()
    for wire in malformed:
        require(decaps(table, h, Z, wire) is None and h.last is None, "invalid before H")
    require(pack((0xabc, 0x123, 3328), 3329) == bytes.fromhex("bc3a12000d"), "12-bit order")
    sizes = []
    for count in (512, 41 * 256):
        v = (0, 3328) * (count // 2)
        encoded = pack(v, 3329)
        sizes.append(len(encoded))
        require(unpack(encoded, count, 3329) == v, "full-width round trip")
    require(sizes == [768, 15744], "full-width lengths")

    image = raw((1, 2), Coins(1, ZERO_LEFT, ZERO_TAIL))
    lifts = [tuple((v + f*r) % Q for v, f in zip(image, PK[0], strict=True)) for r in range(Q)]
    require(len(set(lifts)) == Q and len(set(map(project, lifts))) == 1, "same coset")
    wire = pack(project(lifts[0]), Q)
    for lift in lifts:
        require(h((1, 2), pack(project(lift), Q)) == h((1, 2), wire), "same H pair")

    # Two distinct classes. Offset their left public signals; right noise fills all 3^6
    # possibilities. Exactly one right vector matches the fixed projected target.
    target = project(raw((0, 0), Coins(0, ZERO_LEFT, ZERO_TAIL)))
    left_bits = ((0, 0), (0, 1), (0, 0), (0, 1))
    matches = sum(project(raw((1, 0), Coins(0, left_bits, right))) == target
                  for right in product((-1, 0, 1), repeat=TAIL))
    require(matches == 1, "conditional pairwise tail collision count")
    result = {label: check_table(t) for label, t in tables().items()}
    require(result["clean"]["class_outcomes"] == {"exact": 9}, "clean classes")
    require(result["faulty"]["class_outcomes"] == {"exact": 7, "wrong": 1, "reject": 1},
            "faulty classes")
    n, q = 256, 3329
    messages = q**(2*n)
    require(((messages * (messages - 1)) << 17233) < 2 * 9**(36*n), "injectivity bound")
    require((3**(77*n) << 85578) < q**(39*n), "uniform-game support bound")
    _, marginal = scalar_tails()
    delta = 6144 * marginal
    require(delta < Fraction(1, 2**149), "quotient failure bound")
    print(json.dumps({"q": Q, "n": 1, "ell": ELL, "B": 0, "m0": LEFT,
                      "class_count": len(CLASSES), "canonical_per_table": Q**(COLUMNS-1),
                      "malformed_rejected_before_H": len(malformed), "coset_lifts": len(lifts),
                      "full_widths_bytes": sizes, "collision_lt_2_to_minus": 17233,
                      "uniform_support_lt_2_to_minus": 85578, "delta_lt_2_to_minus": 149, "conditional_collision_matches": matches,
                      "conditional_tail_choices": Q**TAIL, "tables": result}, indent=2))


if __name__ == "__main__":
    main()
