"""Local DGR1 profile 1. Row-major dense A and C, canonical 12-bit coefficients."""
from dgh_rrt import ELL, H, N, Q

M0 = 4
COLS = M0 + H * ELL
ROWS = {b"A": H, b"C": 1}
POLY_BYTES = N * 12 // 8


def header(kind):
    return b"DGR1" + kind + b"\x01\0\0"


def encode(kind, rows):
    if len(rows) != ROWS[kind] or any(len(row) != COLS for row in rows):
        raise ValueError("bad object shape")
    out = bytearray(header(kind))
    for row in rows:
        for poly in row:
            if len(poly) != N or any(not 0 <= c < Q for c in poly):
                raise ValueError("noncanonical polynomial")
            for i in range(0, N, 2):
                x, y = poly[i:i + 2]
                out.extend((x & 255, (x >> 8) | ((y & 15) << 4), y >> 4))
    return bytes(out)


def decode(kind, data):
    if len(data) != 8 + ROWS[kind] * COLS * POLY_BYTES or data[:8] != header(kind):
        raise ValueError("bad length or header")
    polynomials = []
    for start in range(8, len(data), POLY_BYTES):
        block = int.from_bytes(data[start:start + POLY_BYTES], "little")
        poly = tuple((block >> (12 * i)) & 4095 for i in range(N))
        if any(x >= Q for x in poly):
            raise ValueError("noncanonical coefficient")
        polynomials.append(poly)
    return tuple(tuple(polynomials[i:i + COLS]) for i in range(0, len(polynomials), COLS))
