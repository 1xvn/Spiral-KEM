"""Classical SHAKE256 reference for the m0=6 quotient KEM. Research use only."""

from dataclasses import dataclass
from hashlib import shake_256
from hmac import compare_digest
from secrets import token_bytes

import dgh_rrt as d
from quotient_secret_experiment import LEFT, WIDTH, decode_class, lift, measure, project

F_TAG = b"Spiral-KEM/DGH-RRT-m6/v1/F\x00"
H_TAG = b"Spiral-KEM/DGH-RRT-m6/v1/H\x00"
X_POLYS = LEFT + WIDTH - 1
POLY_BYTES = 12 * d.N // 8
KEY_BYTES = 32
CBD_BYTES = LEFT * d.N // 4
TAIL_LIMIT = 9644
F_MAX_BYTES = CBD_BYTES + TAIL_LIMIT


def encode(polys, count):
    if len(polys) != count:
        raise ValueError("wrong polynomial count")
    out = bytearray()
    for poly in polys:
        if len(poly) != d.N or any(not 0 <= x < d.Q for x in poly):
            raise ValueError("noncanonical polynomial")
        for i in range(0, d.N, 2):
            a, b = poly[i:i + 2]
            out.extend((a & 255, (a >> 8) | ((b & 15) << 4), b >> 4))
    return bytes(out)


def decode(wire, count):
    if not isinstance(wire, bytes) or len(wire) != count * POLY_BYTES:
        raise ValueError("expected exact-length immutable bytes")
    polys = []
    for start in range(0, len(wire), POLY_BYTES):
        poly = []
        for i in range(start, start + POLY_BYTES, 3):
            lo, mid, hi = wire[i:i + 3]
            a, b = lo | ((mid & 15) << 8), (mid >> 4) | (hi << 4)
            if a >= d.Q or b >= d.Q:
                raise ValueError("noncanonical coefficient")
            poly.extend((a, b))
        polys.append(tuple(poly))
    return tuple(polys)


def xof_bytes(message):
    """hashlib exposes prefixes. Yield each offset once, even across refills."""
    state = shake_256(message)
    offset, end = 0, 1024
    while True:
        yield from state.digest(end)[offset:]
        offset, end = end, 2 * end


def _polys(flat):
    return tuple(tuple(flat[i:i + d.N]) for i in range(0, len(flat), d.N))


def sample_errors(stream):
    left = []
    for _ in range(CBD_BYTES):
        byte = next(stream)
        for shift in (0, 2, 4, 6):
            left.append(((byte >> shift) & 1) - ((byte >> (shift + 1)) & 1))
    right = []
    while len(right) < WIDTH * d.N:
        byte = next(stream)
        if byte < 252:
            right.append(byte % 9 - 4)
    return _polys(left), _polys(right)


def _read_exact(read, n):
    chunk = read(n)
    if not isinstance(chunk, bytes) or len(chunk) != n:
        raise ValueError("entropy source returned the wrong number of bytes")
    return chunk


def _uniform_poly(read):
    coeffs = []
    while len(coeffs) < d.N:
        word = int.from_bytes(_read_exact(read, 2), "little") & 4095
        if word < d.Q:
            coeffs.append(word)
    return tuple(coeffs)


@dataclass(frozen=True, repr=False)
class SecretKey:
    public: tuple
    trapdoor: tuple
    fallback: bytes


def keygen(*, read=token_bytes):
    """An injected read(n) is for public deterministic fixtures only."""
    a0 = tuple(tuple(d.ONE if i == j else d.ZERO for j in range(d.H))
               + tuple(_uniform_poly(read) for _ in range(d.H)) for i in range(d.H))

    def cbd2_poly():
        return tuple((b & 3).bit_count() - ((b >> 2) & 3).bit_count()
                     for b in _read_exact(read, d.N))

    trapdoor = tuple(tuple(cbd2_poly() for _ in range(WIDTH)) for _ in range(LEFT))
    public, _ = d.public_and_trapdoor(a0, trapdoor)
    fallback = encode((_uniform_poly(read), _uniform_poly(read)), 2)
    return public, SecretKey(public, trapdoor, fallback)


def _encryption_errors(class_wire, bounded):
    message = F_TAG + class_wire
    if not bounded:
        return sample_errors(xof_bytes(message))
    # A single fixed prefix also bounds physical XOF output, including prefetch.
    prefix = shake_256(message).digest(F_MAX_BYTES)
    try:
        return sample_errors(iter(prefix))
    except StopIteration:
        return None  # F exhausted its budget before the 9,216th accepted byte.


def _encrypt(public, class_wire, bounded):
    h = decode(class_wire, 2)
    errors = _encryption_errors(class_wire, bounded)
    if errors is None:
        return None
    left, right = errors
    raw = d.forward(public, (d.ZERO,) + h, left, right)
    return encode(project(raw, public[0]), X_POLYS)


def _shared_key(class_wire, wire):
    return shake_256(H_TAG + class_wire + wire).digest(KEY_BYTES)


def encaps(public, *, read=token_bytes, bounded=False):
    """Return (ciphertext, key), or None if the selected bounded F fails."""
    h = (_uniform_poly(read), _uniform_poly(read))
    class_wire = encode(h, 2)
    wire = _encrypt(public, class_wire, bounded)
    if wire is None:
        return None
    return wire, _shared_key(class_wire, wire)


def decaps(sk, wire, *, bounded=False):
    """Bounded reencryption exhaustion selects the usual implicit rejection key."""
    x = decode(wire, X_POLYS)
    observations = measure(sk.trapdoor, lift(x))
    selected = sk.fallback
    try:
        guess = decode_class(observations)
    except ValueError:
        pass  # Canonical input but no compatible class. Use H(z, wire).
    else:
        class_wire = encode(guess, 2)
        expected = _encrypt(sk.public, class_wire, bounded)
        if expected is not None and compare_digest(expected, wire):
            selected = class_wire
    return _shared_key(selected, wire)
