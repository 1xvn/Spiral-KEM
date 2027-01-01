# TLS send diagnostics at the final 16-byte copy

Memcheck already marked all 16 source bytes as at least partly undefined
before the copy into the second application reply. The next `writev`
on that thread submitted the same destination buffer. Its only vector
had the same 16 marked positions, and Memcheck printed the original
warning. This observation moves the investigation upstream of the append.
It does not identify the first producer of the marks or prove a defect.

## Observations

We used the [TLS-only control](../matched-tls-0950ecb/observe.py) and
[delayed shutdown](../tls-shutdown-polls-0950ecb/README.md) on loopback.
Each connection used a fresh disposable Ed25519 certificate, TLS 1.3 and
`TLS_AES_256_GCM_SHA384`. The client verified all four replies
(980, 72, 120 and 57 bytes) and shut down normally. The server observed
EOF and reported active, pending and live keys all zero.

| Observation | Undefined source bytes / 16 | Vector 0, 94 bytes | Warning line | Errors / contexts | Memcheck / collector |
|---|---:|---|---:|---:|---:|
| Boundary only | unobserved | [78, 94), 16 | 59 | 6 / 3 | 99 / 1 |
| Same boundary plus one copy source | 16 | [78, 94), 16 | 30 | 4 / 1 | 99 / 1 |

The two extra printed contexts in the first log were receive-side decrypt
warnings. Their absence from the second log gives no evidence of a fix.
Both runs printed `Syscall param writev(vector[0]) points to uninitialised byte(s)`
through Tokio, SyncWriteAdapter and ChunkVecBuffer. The reported address was
78 bytes into a 94-byte allocation from PrefixedPayload. Both origin stacks
reported a stack allocation in `ring::ec::curve25519::ed25519::eddsa_digest`.
That allocation site alone cannot explain the marks. The strict verdict
remains **failed**. The separate leak controls are outside this comparison.

## Matching the range

The diagnostic [candidate build](../tls-receive-records-0950ecb/README.md#make-a-separate-observation)
uses rustls 0.23.46 and ring 0.17.14. See rustls
`src/crypto/ring/tls13.rs` lines 209–220 and `src/msgs/message/outbound.rs`
lines 192–199 and 219–225, and ring `src/aead/less_safe_key.rs` lines 133–134.
The vector reserves five header bytes. The 72-byte reply and one inner type
byte precede the 16-byte tag. Encoding fills the header in the same vector.

The [GDB observer](watch.py) checked prefix lengths 808, 986, 78 in order.
Only the third stop queried V bits. These offsets are specific to the
retained diagnostic ELF on Linux x86-64.

```text
127780  lea    rax,[rsp+0x38]
127785  movups xmm0,[rax]
127788  movups [r13+r12],xmm0
12778e  add    r12,0x10
```

At 0x127780 the observer requested only the 16 shadow bytes at RSP+0x38.
It held R13 in memory and required R12 = 78. At entry to the next
interposed writev (offset 0x1420), it required the same thread, count one,
iov_base equal to R13 saved at the copy and iov_len = 94. Only the
descriptor was read. GDB detached before the boundary probe ran.
The probe used VALGRIND_GET_VBITS and forwarded the original vector.
Neither probe logged tag bytes, payloads, runtime pointers or raw masks.
Counts include partially undefined bytes. Matching counts do not establish
identical bit masks or data flow through every intervening instruction.

An earlier rebuilt probe without the writev warning was excluded. A separate
earlier debugger attempt reported unavailable V bits and provides no
definedness result. No repeats were used to select a warning. A useful
next observation would distinguish the separate tag result before it is
returned from the value at this copy. No change to production or suppressions
follows from these observations.

## Recheck the comparison

From the repository root, run the following offline checks.

```bash
set -eu
cd docs/evidence/tls-writev-0950ecb
sha256sum --strict -c SHA256SUMS
python3 -I -B check.py
python3 -I -B test_check.py -v
```

The [extract](observations.json) gives the boundary and follow-up in order.
`lines` lists the vector, warning and origin line numbers. `writev` gives
index, length, first marked byte, exclusive end and count. `copy_source`
gives the destination offset, source length and marked count.
`matched_iovec` gives index and length. Exit 0 checks consistency of
the saved failure evidence. The tests use synthetic shadow responses.
With the private collector directories, use
`python3 -I -B check.py --originals BOUNDARY FOLLOWUP` for log and shutdown
prefix verification. The public extract cannot independently verify the
raw logs, which remain private.

## Live observation conditions

Debian 13 x86-64, Rust 1.99.1, GCC 14.2.0 for the observer, glibc 2.41,
Python 3.12.14, Valgrind 3.24.0 and GDB 16.3. Both runs used the same
diagnostic executable and loader-local interposer. SHA-256 values follow.

```text
2c6d946449f3a8447d665edd2e4b15c922c3ef8c5f786ebd75294457ba77c1a7  matched_tls
f26b2abad615d712a2f398b361988374fe18c72d0e95bcecf714829078e2dd44  boundary.so
```

Each run used one TLS-only trial with a 75-second child limit, a 90-second
collector limit and five seconds of termination grace. Memcheck enabled
track-origins, full leak checking, all leak kinds, definite and possible
leak errors and error exit 99. The second run attached vgdb after listen
and before the client connected. The private launcher checked the hashes
and child identity and supplied the load bases in TX_BASE and TX_EDGE and
a fresh TX_OUTPUT directory. It required a ready marker before connecting,
the done marker and debugger exit 0. The debugger file is provided for
inspection and offline tests. The private launcher, binaries and logs are
not distributed here. Recheck instruction boundaries and descriptor ABI
before attempting a new observation on a different build. Fresh certificates,
scheduling and observation can affect the diagnostics. Neither run measures
the uninstrumented release.
