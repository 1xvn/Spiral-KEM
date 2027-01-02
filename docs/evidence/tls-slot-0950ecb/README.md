# A full 16-byte store with Memcheck marks at the next instruction

One TLS-only connection reached a single 16-byte store into the result
slot. Memcheck marked all 16 bytes at the next instruction, before the
success status was written. The same logical range was marked at return,
at the final copy and on submission to `writev`. This observation rules
out a missing destination byte in this store on this path. It does not
explain the marks.

## Source and instruction check

The [previous return observation](../tls-return-0950ecb/README.md) used
the same Linux x86-64 diagnostic ELF built from
[0950ecb](https://github.com/1xvn/Spiral-KEM/commit/0950ecb629a9da413b40e06450a16a626f4ead3c).
The candidate and retained Cargo.lock files matched. The cached ring
0.17.14 crate matched the locked SHA-256, and the five local source
files below matched their archive entries byte for byte.

* `src/aead.rs` lines 139 and 166 define a tag of 16 bytes.
* `src/aead/less_safe_key.rs` lines 133–134 and 151–157 and
  `src/aead/algorithm.rs` lines 119–127, 157–164 and 188–199 connect
  the successful append to the AES-GCM seal operation.
* `src/aead/aes_gcm.rs` lines 203–207 dispatch to the observed backend.
  `src/aead/aes_gcm/aeshwclmulmovbe.rs` lines 30–80 call `seal_finish`,
  which returns a complete Tag on success in `aes_gcm.rs` lines 283–300.

To compare the sources using a populated Cargo cache and Bash, run
the following from the checkout with the candidate commit available.

```bash
set -euo pipefail
cache=${CARGO_HOME:-$HOME/.cargo}/registry
crate=("$cache"/cache/index.crates.io-*/ring-0.17.14.crate)
test "${#crate[@]}" -eq 1
digest=a4689e6c2294d81e88dc6261c768b63bc4fcdb852be6d1352498b114f61383b7
git show 0950ecb629a9da413b40e06450a16a626f4ead3c:protocol_rust/Cargo.lock |
  grep -A3 '^name = "ring"$' | grep -Fx "checksum = \"$digest\""
printf '%s  %s\n' "$digest" "${crate[0]}" | sha256sum --strict -c -
for f in aead.rs aead/{less_safe_key,algorithm,aes_gcm,aes_gcm/aeshwclmulmovbe}.rs; do
  tar -xOf "${crate[0]}" "ring-0.17.14/src/$f" |
    cmp - "$cache"/src/index.crates.io-*/ring-0.17.14/src/"$f"
done
```

In this image the caller supplies the slot at RSP+0x37. Its first byte
holds status. The tag occupies the following 16 bytes. At the third call,
the observer checked RDI+1 against RSP+0x38 with prefix length 78.
The observed path in `aeshwclmulmovbe::seal` then executed the following
instructions, shown as ELF offsets.

```text
0xe3bd2  movups XMMWORD PTR [rbx+0x1],xmm0
0xe3bd6  mov    BYTE PTR [rbx],0x0
```

The observer stopped at both instruction starts. RBX+1 matched the caller's
tag slot both times on the same thread. The first instruction covers
slot offsets 1 through 16 inclusive. At 0xe3bd6 only the data store had
completed. The status store cannot overwrite those bytes. The caller then
took the success path. Other dispatch paths were not measured.

## One gated trial

We retained the previous ELF, interposer, Valgrind 3.24.0, GDB 16.3,
glibc 2.41, options, four exchanges and shutdown gate. The new connection
used a fresh disposable Ed25519 leaf. The [observer generator](prepare_slot.py)
adds one shadow query after the store. The other stops establish location
and continuity. The observer records positions, lengths and definedness
counts only. It does not request result values or retain shadow masks.

| Same trial, second application reply | Range in the 94-byte vector | Bytes with at least one undefined bit |
|---|---|---:|
| Immediately after store, 0xe3bd6 | [78, 94) | 16 |
| Caller return, 0x127751 | [78, 94) | 16 |
| Copy source, 0x127780 | [78, 94) | 16 |
| Next single writev vector | [78, 94) | 16 |

The [existing vector check](../tls-writev-0950ecb/README.md) matched
the same destination and thread. The vector, original syscall warning
and reported stack allocation in `eddsa_digest` appeared at lines 28,
30 and 57. The 28 lines from warning through origin matched the prior
trial after normalizing process identifiers and addresses.

TLS 1.3 negotiated `TLS_AES_256_GCM_SHA384`. All four replies matched,
the peer shut down normally and active, pending and live key counts
finished at zero. Child elapsed time was 2.718 s under a 75 s limit,
collector time 3.252 s under a 90 s limit. There was one trial and no
retry. GDB exited 0. **Strict diagnostics failed** with 4 errors in
1 context, 0 suppressions, Memcheck exit 99 and collector exit 1.

A full-width store can propagate undefinedness. Neither the write width
nor the reported allocation distinguishes an actual initialization
defect from a tool effect. This trial did not inspect the producer's
input to the store. Counts do not establish equality of individual bits.
No fix or change to the release verdict follows. Missing warning, lost
slot identity or unavailable V bits leave the comparison inconclusive.

## Verify the saved failure

```bash
set -eu
cd docs/evidence/tls-slot-0950ecb
sha256sum --strict -c SHA256SUMS
python3 -I -B verify_slot.py
python3 -I -B test_slot.py -v
```

The [extract](observation.json) lists each range as offset, length and
marked count, the iovec as index and length, and log lines in the order
above. Exit 0 verifies consistency of that record and the regenerated
observer digest. The tests use synthetic metadata. With the private
trial directory, add `--originals PRIVATE_TRIAL` to the verifier.
The raw logs, launcher and binaries remain private.

For the same private setup, use `python3 -I -B prepare_slot.py NEW_WATCH_FILE`
in place of the previous observer generator. Check the ELF and interposer
digests against the extract before use. With that exact ELF, inspect the
instructions using `objdump -d -M intel --start-address=0xe37f0 --stop-address=0xe3c04 "$ELF"`.
The offsets and calling convention are specific to this diagnostic build.
