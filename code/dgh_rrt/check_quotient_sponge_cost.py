"""Classical checks of FIPS 202 padding, Claim 3.15 addresses and query accounting."""
from hashlib import shake_256
import json

from quotient_shake256 import F_TAG, H_TAG, F_MAX_BYTES, KEY_BYTES, POLY_BYTES, X_POLYS


RATE = 136
ZERO = bytes(RATE)
MASK = (1 << 1600) - 1


def check(ok, label):
    if not ok:
        raise AssertionError(label)


def pad(message):
    extra = RATE - len(message) % RATE
    tail = bytearray(extra)
    tail[0] = 0x1f
    tail[-1] |= 0x80
    return message + tail


def padding_control(message):
    # FIPS 202 bit strings, packed least significant bit first in each byte.
    zeros = (-8 * len(message) - 4 - 2) % (8 * RATE)
    bits = [1] * 4 + [1] + [0] * zeros + [1]
    suffix = bytes(sum(bit << j for j, bit in enumerate(bits[i:i + 8]))
                   for i in range(0, len(bits), 8))
    check(pad(message) == message + suffix, "Alg. 9 suffix")
    return zeros


class CountingPermutation:
    """Public reversible 1600-bit test fixture. It supplies no hardness assumption."""
    def __init__(self):
        self.calls = 0

    def __call__(self, x):
        self.calls += 1
        x = ((x << 37) & MASK) | (x >> (1600 - 37))
        return (x + 13) & MASK


def absorb(word, perm):
    check(len(word) % RATE == 0, "integral blocks")
    state = 0
    for i in range(0, len(word), RATE):
        state = perm(state ^ int.from_bytes(word[i:i + RATE], "little"))
    return state


def rate_bytes(state):
    return state.to_bytes(200, "little")[:RATE]


def path(message, out_bytes):
    word = pad(message)
    zeros = padding_control(message)
    perm = CountingPermutation()
    state = absorb(word, perm)
    a = perm.calls
    stream = bytearray(rate_bytes(state))
    while len(stream) < out_bytes:
        state = perm(state)
        stream.extend(rate_bytes(state))
    blocks = len(stream) // RATE
    other = CountingPermutation()
    one_block_calls = b"".join(rate_bytes(absorb(word + ZERO * j, other)) for j in range(blocks))
    check(stream == one_block_calls, "Claim 3.15 including last unexposed bytes")
    check(other.calls == sum(a + j for j in range(blocks)), "independent recomputation cost")
    return {"input_bytes": len(message), "output_bytes": out_bytes, "pad_suffix_bytes": len(word)-len(message),
            "pad10star1_zero_bits": zeros, "padded_bytes": len(word), "absorbs": a, "output_blocks": blocks,
            "extra_squeezes": blocks-1, "last_visible_bytes": out_bytes-(blocks-1)*RATE,
            "one_forward_evaluation": perm.calls, "clean_XOR_via_history": 2*perm.calls,
            "max_block_address_length": a+blocks-1, "separate_recomputations_forward": other.calls}


def locate(word):
    """Recognize a visible #44 block after removing all terminal zero blocks."""
    check(len(word) % RATE == 0, "block oracle address")
    end = len(word)
    while end and word[end-RATE:end] == ZERO:
        end -= RATE
    j = (len(word)-end) // RATE
    for tag, payload_len, out_bytes in ((F_TAG, 2*POLY_BYTES, F_MAX_BYTES),
                                        (H_TAG, (2+X_POLYS)*POLY_BYTES, KEY_BYTES)):
        n = len(tag) + payload_len
        if end != (n//RATE + 1)*RATE or not word.startswith(tag):
            continue
        msg = word[:n]
        if pad(msg) != word[:end] or j*RATE >= out_bytes:
            return None
        body = msg[len(tag):]
        for i in range(0, len(body), 3):
            lo, mid, hi = body[i:i+3]
            if (lo | ((mid & 15) << 8)) >= 3329 or ((mid >> 4) | (hi << 4)) >= 3329:
                return None
        return msg, j, min(RATE, out_bytes-j*RATE)
    return None


def extension_controls(f_msg, h_msg):
    def extra(w):
        return shake_256(b"public block fixture\0" + w).digest(RATE)

    def block(w):
        found = locate(w)
        if found is None:
            return extra(w)
        msg, j, visible = found
        return shake_256(msg).digest(j*RATE+visible)[j*RATE:] + extra(w)[visible:]

    for msg, count in ((f_msg, F_MAX_BYTES), (h_msg, KEY_BYTES)):
        full = pad(msg)
        nblocks = (count+RATE-1)//RATE
        addresses = [full + ZERO*j for j in range(nblocks+2)]
        stream = b"".join(block(w) for w in addresses)
        check(stream[:count] == shake_256(msg).digest(count), "preserve visible row")
        last = addresses[nblocks-1]
        cut = count-(nblocks-1)*RATE
        check(block(last)[cut:] == extra(last)[cut:], "partial final block")
        check(locate(addresses[nblocks]) is None and block(addresses[nblocks]) == extra(addresses[nblocks]),
              "first wholly hidden block")
        for length in (1, count-1, count, count+1, count+RATE):
            prefix = b"".join(block(w) for w in addresses[:(length+RATE-1)//RATE])[:length]
            check(prefix == stream[:length], "consistent extension or truncation")
    bad_class = F_TAG + bytes([1, 13, 0]) + bytes(2*POLY_BYTES-3)  # first coefficient 3329
    bad_ct = h_msg[:-3] + bytes([255, 15, 0])
    for w in (b"", ZERO, pad(bad_class), pad(bad_ct), pad(b"outside"), pad(f_msg)[:-1] + b"\x01"):
        check(locate(w) is None and block(w) == extra(w), "independent off-domain block")


def budget(q_f, q_h, q_d, q_plus, q_minus, s):
    # s is a supplied cap on the simulator's full single-block f calls, not a measurement.
    f_slots, h_slots = q_f + 2*(q_d+1), q_h + 2*(q_d+1)
    clean = 2*(79*f_slots + 122*h_slots)
    return {"direct_F": q_f, "direct_H": q_h, "classical_Decaps": q_d,
            "direct_forward": q_plus, "direct_inverse": q_minus,
            "F_slots": f_slots, "H_slots": h_slots, "primitive_direct": q_plus+q_minus,
            "Q_native_XOR": f_slots+h_slots+q_plus+q_minus,
            "theorem_Q_with_interface_conversion": f_slots+h_slots+2*(q_plus+q_minus), "ell": 122,
            "physical_XOR_schedule_primitive_calls_including_direct": clean+q_plus+q_minus,
            "claim_3_15_block_slots_construction_only": 74*f_slots+h_slots,
            "assumed_simulator_block_calls": s, "q_R_to_44": q_f+2*s, "q_H_to_44": q_h+2*s,
            "q_D_to_44": q_d}


def main():
    f_msg = F_TAG + bytes(2*POLY_BYTES)
    h_msg = H_TAG + bytes((2+X_POLYS)*POLY_BYTES)
    f, h = path(f_msg, F_MAX_BYTES), path(h_msg, KEY_BYTES)
    check((f["absorbs"], f["output_blocks"], f["one_forward_evaluation"]) == (6, 74, 79), "F schedule")
    check((h["absorbs"], h["output_blocks"], h["one_forward_evaluation"]) == (122, 1, 122), "H schedule")
    for length in (0, 134, 135, 136):  # Includes suffix and final bit sharing one byte.
        padding_control(bytes(length))
    extension_controls(f_msg, h_msg)
    example = budget(3, 2, 2, 2, 1, 5)
    check((example["Q_native_XOR"], example["theorem_Q_with_interface_conversion"], example["q_R_to_44"], example["q_H_to_44"],
           example["physical_XOR_schedule_primitive_calls_including_direct"]) == (20, 23, 13, 12, 3377),
          "ledger example")
    print(json.dumps({"rate_bits": 1088, "capacity_bits": 512, "F": f, "H": h,
                      "padding_and_extension_controls": "passed", "ledger_example": example}, indent=2))


if __name__ == "__main__":
    main()
