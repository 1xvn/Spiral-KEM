# Release trace after Finished on OCI and WSL

This review covers the preserved normal loopback with and without experimental KEM secret marking on source commit [`9d8e8a7`](https://github.com/1xvn/Spiral-KEM/commit/9d8e8a7d3d422804a22cd3ef967bfc67900beea0). In both marked runs, GDB recorded zero Memcheck errors through the Finished comparison and one immediately after the authentication-result branch. The table below follows the additional contexts through session shutdown.

## Evidence

Both hosts negotiated TLS 1.3 with `TLS_AES_256_GCM_SHA384`. Both ran GDB 15.1, Valgrind 3.22.0 and glibc 2.39. The OCI Valgrind build included a patch to read the return-register shadow bits. The pinned dependencies include ring 0.17.14, rustls 0.23.46, ChaCha20Poly1305 0.10.1, subtle 2.6.1 and hex 0.4.3.

| Platform | Kernel | Release ELF SHA-256 |
| --- | --- | --- |
| OCI AArch64, Neoverse-N1 | `7.0.0-1013-oracle` | `1a58a0870534d3fbd08969f9200cfc55c75af041a6a7d34ab24e33ebe0384f1c` |
| WSL2 x86-64, Intel Core i7-12700 | `6.18.58.1-microsoft-standard-WSL2` | `9cebb8cb6a3a0779a4ae2b89c050e98d8585ed0ef1047511202b24d5e2545221` |

| Platform | Run | Errors / contexts | Memcheck exit | GDB exit |
| --- | --- | ---: | ---: | ---: |
| OCI | `valid-public` (unmarked control) | 0 / 0 | 0 | 0 |
| OCI | `valid-marked` | 73 / 8 | 99 | 0 |
| WSL | `valid-public` (unmarked control) | 5 / 2 | 99 | 0 |
| WSL | `valid-marked` | 76 / 8 | 99 | 0 |

All four runs recorded one authenticated request–response, authenticated CLOSE, a normal server exit, released admission, a closed authentication key and `live_keys=0`. Memcheck exit 99 remains the recorded diagnostic failure. The JSON records the original log, GDB log, execution receipt and server output digests for each run. [Evidence index](evidence/release_trace_readback/review.json)

The readback checked the archive digests and all 61 OCI and 62 WSL manifest entries. It matched captured ELF digests to the run receipts and selected disassembly words to the ELF bytes. The following line numbers refer to `valid-marked/memcheck.log` unless the row identifies the unmarked control. The table uses ELF addresses derived from the recorded load bias `0x108000`. The top libc syscall frames use a different mapping.

## Context-by-context comparison

| Use and interpretation | OCI marked | WSL marked | WSL unmarked control |
| --- | --- | --- | --- |
| Finished result. The branch consumes the outcome of the MAC comparison. It accounts for the first context on each marked run. | `0xd9fc8`, lines 15–26 | `0x196a59`, lines 15–26 | No warning at this site |
| ServerFinished TLS write. Both marked contexts lead through `FrameIo::send` to `writev`, report a byte inside a 94-byte TLS ciphertext buffer and name `schedule::expand::<32>` as the origin. | Lines 28–56 | Lines 28–56 | A different write: lines 15–43 lead through `transport::write_record` to a 142-byte buffer, with origin `ring::ec::curve25519::ed25519::eddsa_digest`. |
| Record AEAD tag decision and result forwarding. The dependency compares the full tag, reduces the equality results and then branches on the outcome. The caller tests that returned result to decide whether to propagate an authentication error. The reported origin is `schedule::expand::<4>`. | `0x12cf90`, lines 58–71. Result forwarding at `0x11bcb8`, lines 73–85 and 88–100, with different worker stacks. | `0x1fb551`, lines 59–72. Result forwarding at `0x1e6947`, lines 74–86. | No warning at these sites |
| TLS record authentication. The WSL branch consumes the result of a 16-byte `ring_core_0_17_14__CRYPTO_memcmp`, verified from the call relocation and symbol. Both WSL contexts have the same use site, TLS receive stack and `eddsa_digest` origin. | No warning at this site | `0x14a3a9`, lines 89–103 | `0x14a3a9`, lines 46–60 |
| Authenticated CLOSE reason. After AEAD success and a one-byte length check, the receiver reads the reason at a fixed address and tests the range `0..=2`. | `0x11bcdc`, lines 102–114 | `0x1e695e`, lines 105–117 | No warning at this site |
| Diagnostic hex encoding. Each nibble of the reported `transcript_hash` selects a table entry. | Low `0xd7ee0`, lines 117–129. High `0xd7ee4`, lines 131–143. | High `0x19476b`, lines 119–131. Low `0x194770`, lines 133–145. | No warning at these sites |

The unmarked WSL run has a write warning at the same libc syscall as the marked run. The callers, buffer sizes and origin stacks distinguish the two. The separate TLS receive warning does match across WSL runs. The origin stack identifies the location Memcheck associated with the shadow state. The root cause and any relationship to the historical GHASH diagnostics remain undetermined. [Historical diagnostics](MEMORY_FOLLOWUP.md)

The `transcript_hash` name was confirmed at the emitting call site with an ELF literal on OCI and immediate stores on WSL. The digest is SHA-256 over CH, SH, CK and SF. The frames are shared by the peers over TLS and the server emits the digest in the session JSON. The Finished MAC can carry the experimental shadow bits into this digest. Application keys and nonce prefixes are derived and stored separately. The verified load instructions in both binaries are indexed by digest nibbles. [Server JSON](src/main.rs#L504-L506) · [Key schedule](src/schedule.rs#L101-L122)

Source for the observed boundaries is the [server Finished check and output](src/handshake.rs#L353-L374), [record authentication and CLOSE check](src/records.rs#L207-L229), [CLOSE handling](src/channel.rs#L504-L517) and [the pinned AEAD implementation](https://docs.rs/crate/chacha20poly1305/0.10.1/source/src/cipher.rs). The aggregate counts track Memcheck contexts. They cannot establish how often a given record triggered a context or which of the two OCI caller stacks handled a specific record.

## Outcome and limits

The normal-run observations establish branch and address dependencies at the listed sites. No direct key-byte indexing was identified in these contexts. The review leaves timing and cache effects unmeasured and makes no whole-path constant-time determination. This pass performed no new dynamic runs and did not reclassify reject scenarios. The Runtime memory diagnostics strict failure is tracked separately. [Memory diagnostics](LIBTEST_MEMORY.md)

The evidence index contains digests, contextual line references, counts and selected ELF instruction bytes. The two complete original archives remain in local evidence storage under the filenames recorded there.
