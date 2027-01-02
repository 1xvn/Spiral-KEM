# Definedness at the TLS seal return

In one normal TLS-only connection, Memcheck marked all 16 result bytes
at the first instruction after the seal call. All 16 were marked again
just before the final copy. The same submission reproduced the original
`writev` warning. The marks were present by the time the caller regained
control. The next question concerns how the producer builds and returns
the result.

| Same trial | Logical interval in vector 0 | Bytes with at least one undefined bit |
|---|---|---:|
| Seal return | [78, 94) | 16 / 16 |
| Final copy source | [78, 94) | 16 / 16 |
| Submitted 94-byte vector | [78, 94) | 16 / 16 |

## What changed

We reused the [previous TLS-only fixture and boundary probe](../tls-writev-0950ecb/README.md)
on Debian x86-64, with the retained diagnostic executable built from
[0950ecb](https://github.com/1xvn/Spiral-KEM/commit/0950ecb629a9da413b40e06450a16a626f4ead3c).
The diagnostic setup adds one V-bit query at the return boundary.
There was no rebuild, suppression change or retry. Both trials used
Valgrind 3.24.0, GDB 16.3, glibc 2.41, the same gated shutdown and
fresh, distinct Ed25519 certificates. The [extract](observation.json)
identifies the executable, interposer, generated observer and private
logs by SHA-256. The observer retained positions, lengths and counts
only. It did not log data bytes, pointers or individual shadow masks.

In ring 0.17.14, `src/aead/less_safe_key.rs` lines 133–134 and 151–157
call the seal operation and extend the output on success. See also
`src/aead/algorithm.rs` lines 119–127. In this particular executable,
the caller passes the result slot at RSP+0x37 and tests its status byte
on return. The following 16 bytes are the source of the successful
append. The offsets below belong to this ELF only.

```text
127737  lea    rdi,[rsp+0x37]
12774f  call   rax
127751  cmp    byte ptr [rsp+0x37],0
127756  je     12776e
12776e  mov    rax,[rsp+0x8]
127773  sub    rax,r12
127776  cmp    rax,0xf
12777a  jbe    12780e
127780  lea    rax,[rsp+0x38]
127785  movups xmm0,[rax]
127788  movups [r13+r12],xmm0
```

After the two earlier prefix lengths 808 and 986, the observer stopped
at 0x127751 with length 78. It queried only the shadow state of the
16 bytes at RSP+0x38. Reaching 0x127780 confirmed the successful
append path. Both stops required the same thread, source slot,
destination base and length. The instructions on this path check
status and available capacity without writing to the source slot.
The original iovec check then matched the destination base with a single
94-byte vector on that thread. The offset is five header bytes plus
a 72-byte reply and one inner type byte. The three counts describe
the same logical range. They cannot establish equality of raw V bits.

## Outcome and limits

TLS 1.3 negotiated `TLS_AES_256_GCM_SHA384`. All four replies matched.
The server observed EOF and reported zero active connections, pending
connections and live keys. Child time was 4.459 s under a 75 s limit,
with 5.022 s elapsed under a 90 s collector limit. The debugger exited 0.
**Strict diagnostics failed** with four errors in one context, zero
suppressions, Memcheck exit 99 and collector exit 1.

The vector marker, syscall warning and reported stack allocation in
`eddsa_digest` were at log lines 28, 30 and 57. The 28 lines from
the warning through the allocation matched the prior copy observation
after removing process identifiers and addresses. The allocation
does not establish the cause. This comparison cannot distinguish an
initialization defect from tool behavior or identify the first instruction
that produced the marks. It establishes no fix, no conclusion about the
uninstrumented release and no change to receive or leak diagnostics.

## Offline reproduction

From the repository root, run the following commands.

```bash
set -eu
cd docs/evidence/tls-return-0950ecb
sha256sum --strict -c SHA256SUMS
python3 -I -B verify_return.py
python3 -I -B test_return.py -v
```

The three range entries give offset, length and marked count. The
iovec entry gives index and length. The line numbers follow the order
above. Exit 0 checks the recorded failure and reconstructs the observer
digest. The tests simulate GDB using synthetic metadata. They cover a
defined return, missing shadow state, mismatched storage and a missing
warning. Private log owners can additionally run
`python3 -I -B verify_return.py --originals PRIVATE_TRIAL`.

For the same private setup, generate a fresh observer with
`python3 -I -B prepare.py NEW_WATCH_FILE` and substitute that file for
the previous launcher's private watch.py. The [generator](prepare.py)
requires the exact [previous observer](../tls-writev-0950ecb/watch.py).
Only use these offsets with the specified image hashes. Treat an absent
warning, failed match or unavailable V bits as unobservable. The public
extract cannot recreate the private launch environment or replace the
original logs.
