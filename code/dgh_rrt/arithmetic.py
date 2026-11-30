"""Integer-packing and signed-monomial kernels for the DGH-RRT study."""

from dataclasses import dataclass
from struct import Struct

N, Q, H, ELL = 256, 3329, 3, 12

Poly = tuple[int, ...]
Vector = tuple[Poly, ...]
Matrix = tuple[Vector, ...]
PackedColumns = tuple[tuple[int, ...], ...]
Monomial = tuple[int, int]  # sign, exponent


@dataclass(frozen=True)
class PackedPublicMatrix:
    columns: PackedColumns


@dataclass(frozen=True)
class MonomialTrapdoor:
    rows: tuple[tuple[Monomial, ...], ...]

PACK_POLY = Struct(f"<{N}I")
PACK_PRODUCT = Struct(f"<{2 * N}I")


def _pack_poly(poly: Poly) -> int:
    return int.from_bytes(PACK_POLY.pack(*(value % Q for value in poly)), "little")


def prepare_public_matrix(matrix: Matrix) -> PackedPublicMatrix:
    """Pack the public polynomials in the order used by the transpose product."""
    if len(matrix) != H or len(matrix[0]) < H * ELL:
        raise ValueError("expected a 3-row public matrix with at least 36 columns")
    return PackedPublicMatrix(
        tuple(tuple(map(_pack_poly, column)) for column in zip(*matrix, strict=True))
    )


def forward_packed(matrix: PackedPublicMatrix, vector: Vector, error: Vector) -> Vector:
    """Compute A^T s + e using a prepared public matrix."""
    packed_vector = tuple(map(_pack_poly, vector))
    result = []
    for column, error_poly in zip(matrix.columns, error, strict=True):
        if len(error_poly) != N:
            raise ValueError("expected a 256-coefficient error polynomial")
        coefficients = list(error_poly)
        for public_poly, vector_poly in zip(column, packed_vector, strict=True):
            product = (public_poly * vector_poly).to_bytes(PACK_PRODUCT.size, "little")
            words = PACK_PRODUCT.unpack(product)
            # N * (Q - 1)**2 < 2**32. Unpack each product before summing rows.
            for i in range(N):
                coefficients[i] += words[i] - words[i + N]
        result.append(tuple(value % Q for value in coefficients))
    return tuple(result)


def monomial_trapdoor_product(trapdoor: MonomialTrapdoor, ciphertext: Vector) -> Vector:
    """Compute C1 + T^T C0 for monomial entries stored as (sign, exponent)."""
    left_width = len(trapdoor.rows)
    if len(ciphertext) != left_width + H * ELL or any(len(poly) != N for poly in ciphertext):
        raise ValueError("ciphertext does not match the trapdoor shape")
    left = ciphertext[:left_width]
    right = ciphertext[left_width:]
    result = []
    for column, right_poly in zip(zip(*trapdoor.rows, strict=True), right, strict=True):
        coefficients = list(right_poly)
        for (sign, exponent), poly in zip(column, left, strict=True):
            if sign not in (-1, 1) or not 0 <= exponent < N:
                raise ValueError("Invalid signed monomial.")
            split = N - exponent
            for i, value in enumerate(poly[split:]):
                coefficients[i] -= sign * value
            for i, value in enumerate(poly[:split], start=exponent):
                coefficients[i] += sign * value
        result.append(tuple(value % Q for value in coefficients))
    return tuple(result)
