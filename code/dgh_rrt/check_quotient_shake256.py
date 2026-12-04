"""Verify the full-size public vector and hash transcripts of the quotient reference."""
import argparse
from collections import Counter
from hashlib import sha256
from io import BytesIO
from itertools import chain, islice
import json
from pathlib import Path
import subprocess
from unittest.mock import patch

import dgh_rrt as d
import quotient_shake256 as kem

GOLDEN = Path(__file__).resolve().parent / "evidence" / "quotient_shake256"
KEY_SEED = b"Spiral-KEM/public-vector/quotient-v1/key/0"
CLASS_SEED = b"Spiral-KEM/public-vector/quotient-v1/class/0"
# Independent transcripts follow the published byte spec, without importing KEM tags.
F = b"Spiral-KEM/DGH-RRT-m6/v1/F\0"
H = b"Spiral-KEM/DGH-RRT-m6/v1/H\0"


def check(ok, label):
    if not ok:
        raise AssertionError(label)


def digest(data):
    return sha256(data).hexdigest()


def openssl_xof(payload, n):
    return subprocess.run(["openssl", "dgst", "-shake256", "-xoflen", str(n), "-binary"],
                          input=payload, stdout=subprocess.PIPE, check=True).stdout


def pack(polys):
    # Little-endian integer per polynomial, built from highest degree down.
    out = bytearray()
    for poly in polys:
        word = 0
        for c in reversed(poly):
            check(0 <= c < 3329, "oracle coefficient")
            word = 4096 * word + c
        out.extend(word.to_bytes(384, "little"))
    return bytes(out)


def uniform_poly(reader):
    coeffs = []
    while len(coeffs) < 256:
        raw = reader.read(2)
        check(len(raw) == 2, "public fixture exhausted")
        n = (raw[0] + 256 * raw[1]) % 4096
        if n < 3329:
            coeffs.append(n)
    return tuple(coeffs)


def fixture_inputs():
    # Only the deterministic fixture has fixed finite byte reservoirs.
    keys = openssl_xof(KEY_SEED, 65536)
    classes = openssl_xof(CLASS_SEED, 4096)
    pk, sk = kem.keygen(read=BytesIO(keys).read)
    key_reader = BytesIO(keys)
    for i, row in enumerate(pk):
        check(row[:3] == tuple(d.ONE if i == j else d.ZERO for j in range(3)), "unit pivot block")
        check(row[3:6] == tuple(uniform_poly(key_reader) for _ in range(3)), "uniform M")
    for row in sk.trapdoor:
        for poly in row:
            nibbles = key_reader.read(256)
            expected = tuple((b % 2) + (b // 2 % 2) - (b // 4 % 2) - (b // 8 % 2)
                             for b in nibbles)
            check(poly == expected, "CBD2 trapdoor")
    check(d.matmul(pk, sk.trapdoor + d.gadget_identity()) == d.gadget(), "P [T;I] = G")
    z = pack([uniform_poly(key_reader), uniform_poly(key_reader)])
    check(sk.fallback == z, "fallback class")
    reader = BytesIO(classes)
    h = (uniform_poly(reader), uniform_poly(reader))
    return pk, sk, classes, h, z


def noise_oracle(raw):
    bits = [(b // 2**i) % 2 for b in raw[:384] for i in range(8)]
    left = [a - b for a, b in zip(bits[::2], bits[1::2], strict=True)]
    accepted = [(pos, b % 9 - 4) for pos, b in enumerate(raw[384:], 384) if b <= 251]
    check(len(accepted) >= 9216, "short oracle prefix")
    right = [v for _, v in accepted[:9216]]
    polys = tuple(tuple(part[i:i + 256]) for part in (left, right)
                  for i in range(0, len(part), 256))
    return polys, accepted[9215][0] + 1


def sampler_check():
    # Count every possible input byte at every CBD1 slot and for the 9-way rule.
    cbd = [Counter() for _ in range(4)]
    tail = Counter()
    for b in range(256):
        left, right = kem.sample_errors(chain([b] * 384, [b], [0] * 9216))
        for j in range(4):
            cbd[j][left[0][j]] += 1
        # A following byte whose mapped value differs distinguishes a skipped input.
        if b >= 252:
            _, witness = kem.sample_errors(chain([0] * 384, [b], [1] * 9216))
            check(right[0][0] == -4 and witness[0][0] == -3, "skip each rejected byte")
        else:
            check(right[0][0] == b % 9 - 4, "9-way mapping")
            tail[right[0][0]] += 1
    check(all(counter == {-1: 64, 0: 128, 1: 64} for counter in cbd), "CBD1 masses")
    check(tail == dict.fromkeys(range(-4, 5), 28), "9-way masses")
    tail_bytes = bytes([251, 252, 253, 254, 255, 0]) + bytes([1]) * 9213
    raw = bytes([0xe4]) * 384 + tail_bytes + bytes([252, 253, 254, 255, 250, 99])
    oracle, consumed = noise_oracle(raw)
    stream = iter(raw)
    left, right = kem.sample_errors(stream)
    check(left + right == oracle and consumed == len(raw) - 1 and next(stream) == 99,
          "rejection cursor and final accepted byte")
    return {"cbd1_byte_preimages_per_slot": [64, 128, 64],
            "nine_way_byte_preimages_per_value": 28, "rejected_byte_values": 4,
            "cursor_control_next_byte": 99}


def verify():
    sampling = sampler_check()
    pk, sk, classes, h, z = fixture_inputs()
    class_wire = pack(h)
    check(class_wire != z and kem.decode(class_wire, 2) == h, "class wire")
    f_input = F + class_wire
    raw = openssl_xof(f_input, 16384)
    check(bytes(islice(kem.xof_bytes(kem.F_TAG + class_wire), len(raw))) == raw, "XOF refills")
    noise, consumed = noise_oracle(raw)
    stream = iter(raw[:consumed])
    left, right = kem.sample_errors(stream)
    check(left + right == noise and next(stream, None) is None, "signed coefficients and cursor")
    alpha = tuple(range(256))
    signal = d.matvec(d.transpose(pk), (alpha,) + h)
    c = tuple(d.add(a, b) for a, b in zip(signal, noise, strict=True))
    projected = tuple(d.sub(v, d.mul(p, c[0])) for v, p in zip(c[1:], pk[0][1:], strict=True))
    normal = pack(projected)
    h_input = H + class_wire + normal
    with patch.object(kem, "shake_256", wraps=kem.shake_256) as shake:
        ct, ss = kem.encaps(pk, read=BytesIO(classes).read)
        check([call.args for call in shake.call_args_list] == [(f_input,), (h_input,)],
              "encaps F/H transcripts")
    check(ct == normal and ss == openssl_xof(h_input, 32), "quotient and encapsulated key")
    check(kem.decode(ct, 41) == projected, "canonical ciphertext round trip")
    # X[5] is C[6] after projection, in the gadget block ignored by the class decoder.
    changed = list(projected)
    changed[5] = ((changed[5][0] + 1) % 3329,) + changed[5][1:]
    mismatch = pack(changed)
    # Synthetic canonical lift with incompatible observations in the b block.
    invalid = [d.ZERO] * 41
    invalid[17] = (417,) + d.ZERO[1:]
    base_reject = pack(invalid)
    cases = [("normal", normal, class_wire, True),
             ("base_reject", base_reject, z, False),
             ("reencryption_mismatch", mismatch, z, True)]
    records = {}
    for name, wire, selected, reencryption in cases:
        payload = H + selected + wire
        with patch.object(kem, "shake_256", wraps=kem.shake_256) as shake:
            key = kem.decaps(sk, wire)
        observed = [call.args for call in shake.call_args_list]
        check(observed == ([(f_input,)] if reencryption else []) + [(payload,)], name + " trace")
        check(key == openssl_xof(payload, 32), name + " independent key")
        records[name] = {"F_calls": int(reencryption), "H_calls": 1,
                         "wire_sha256": digest(wire), "H_input_sha256": digest(payload),
                         "key_hex": key.hex()}
    check(records["normal"]["key_hex"] == ss.hex(), "shared secret agreement")

    bad = {"short": ct[:-1], "trailing": ct + b"\x00",
           "coefficient_q": ct[:-3] + bytes([1, (ct[-2] & 240) | 13, ct[-1]]),
           "coefficient_4095": bytes([255, ct[1] | 15]) + ct[2:]}
    for name, wire in bad.items():
        with patch.object(kem, "shake_256", wraps=kem.shake_256) as shake, \
                patch.object(kem, "measure", wraps=kem.measure) as measure:
            try:
                kem.decaps(sk, wire)
            except ValueError:
                pass
            else:
                raise AssertionError(name + " accepted")
            check(not shake.called and not measure.called, name + " must reject before decode/hash")
    # Digest convention for signed errors: one two's-complement byte per coefficient.
    signed_wire = bytes(c % 256 for p in noise for c in p)
    return normal, {"profile": "quotient-m6-shake256-v1", "key_seed_ascii": KEY_SEED.decode(),
                    "class_seed_ascii": CLASS_SEED.decode(), "class_bytes": len(class_wire),
                    "ciphertext_bytes": len(normal), "public_key_row_major_sha256": digest(
                        b"".join(pack(row) for row in pk)), "class_sha256": digest(class_wire),
                    "fallback_class_sha256": digest(z), "F_input_sha256": digest(f_input),
                    "signed_error_bytes_sha256": digest(signed_wire),
                    "F_bytes_consumed": consumed, "F_tail_rejections": consumed - 384 - 9216,
                    "sampler": sampling, "decaps": records,
                    "format_rejections_before_base_decoder_and_XOF": list(bad)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--emit", type=Path, metavar="NEW_DIRECTORY",
                        help="export verified public fixture to a new directory")
    args = parser.parse_args()
    wire, result = verify()
    output = (json.dumps(result, ensure_ascii=True, indent=2) + "\n").encode("ascii")
    if args.emit:
        args.emit.mkdir(exist_ok=False)
        (args.emit / "ciphertext.bin").write_bytes(wire)
        (args.emit / "check.json").write_bytes(output)
    else:
        check((GOLDEN / "ciphertext.bin").read_bytes() == wire, "frozen ciphertext")
        check((GOLDEN / "check.json").read_bytes() == output, "frozen transcripts and keys")
    print(output.decode("ascii"), end="")


if __name__ == "__main__":
    main()
