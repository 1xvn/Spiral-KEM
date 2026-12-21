# TLS leaf comparison and recovery of two key roles

Both studies used the [research candidate](https://github.com/1xvn/Spiral-KEM/commit/0950ecb629a9da413b40e06450a16a626f4ead3c) on Debian 13, Linux 6.18.64 x86-64, Rust 1.99.1, Python 3.12.14. The [retained release hashes](../memory-0950ecb/summary.json) and the [independent build record](../isolated-release-0950ecb/builds.txt) identify three different executables.

| Executable and use | SHA-256 |
|---|---|
| Retained `tls_control` for the two TLS-only observations | `e7c8fb3577c7e92f998b3d616ed4f9d45cfc1b30b29a17066dc091f741b040c0` |
| Retained `spiral-lab` for the session and backup writer | `9f7cad836a5010cd4f20a3b776db194821de526672d9874d04050b07381998d8` |
| Independently rebuilt `spiral-lab` for restore and both health check endpoints | `312b0bb341c17f935788d0aeb6d539ca9e0800922834144b2b80c7da2133d0fd` |

## TLS leaf comparison

**The Spiral receive warning also occurred with an RSA-2048 TLS leaf. Strict memory checks still fail.** The [earlier Ed25519 session](../memory-0950ecb/receive/verified.txt) and the new RSA session reached the same TLS decrypt diagnostic while the Spiral receiver waited for the 40-byte record header. All 14 normalized lines preceding the origin symbol matched the [earlier stack](../memory-0950ecb/versions/summary.json). Memcheck reported a stack allocation in `ring::rsa::padding::mgf1` in place of `eddsa_digest`. The specific Ed25519 allocation is therefore unnecessary for this observation. An allocation site alone does not identify the cause.

The [fixture adapter](leaf.py) used the candidate's test CA and pin policy, generated fresh keys for each trial, and checked the peer certificate against the generated leaf. Only the TLS leaf key choice varied by design. The CA and the separate Spiral signing key remained Ed25519. The TLS-only example does not run the Spiral protocol. Each client verified the server name and CA. Both TLS-only trials completed a 120-byte echo and TLS shutdown. One follow-up Spiral session completed a 64-byte echo and authenticated CLOSE, with zero live KEM keys reported by the server.

All three trials used one loopback connection each, a 75-second cap each, Valgrind 3.24.0, the same glibc 2.41 loader and the [original Memcheck settings](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/memcheck.py#L88-L108). Each negotiated TLS 1.3 and `TLS_AES_256_GCM_SHA384`. No trial was discarded. The table counts **all** diagnostics in each log and identifies one receive context per row. Each collector exited 1 with Memcheck exit 99.

| Server and leaf | Wall seconds | Errors / contexts | Selected log lines | Waiting at | Reported stack allocation |
|---|---:|---:|---|---|---|
| TLS only, Ed25519 | 1.513 | 3 / 2 | 35–47 | EOF read | `eddsa_digest` |
| TLS only, RSA-2048 | 1.563 | 5 / 3 | 19–31 | 120-byte read | `mgf1` |
| Spiral, RSA-2048 | 3.226 | 5 / 3 | 54–68 | 40-byte header read | `mgf1` |

The two TLS-only callers differ. The RSA row cannot confirm the earlier EOF observation. A pending read does not identify which TLS record caused the diagnostic. The comparison cannot assign a defect to a library, establish a false positive, or estimate frequencies. It leaves [the separate tag observation](../memory-0950ecb/tag-state/result.json) inconclusive. Certificate bytes and handshake transcripts varied between runs. Scheduling was uncontrolled.

[Selected stacks, hashes and exits](observations.json) · [Readback](readback.txt) · [Previous call-site check](../memory-0950ecb/receive/check.py)

## Recovery after a failed second publication

**A fresh generation passed the local health check after publication of the TLS key failed.** The retained executable created a recovery key and encrypted two disposable keys. The lab removed the source private files and kept the public CA, certificate and pin. The independent build restored the authentication key to an inactive directory. In the same directory, the TLS temporary file synced successfully, the first `renameat2` with `RENAME_NOREPLACE` returned injected `EIO`, and cleanup unlinked that same temporary file. The TLS restore exited 1. Only the approved authentication key remained, with its inode, contents and permissions unchanged.

The [drill](restore_pair.py) kept the partial directory inactive and restored both roles into a **new** private directory. It compared the authentication fingerprint to the original pin and the TLS SPKI fingerprint to the original certificate. The [candidate health check](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/key_recovery_tests.py#L254-L275) used that directory and the saved public files. Both processes exited 0 after one 64-byte echo and authenticated CLOSE. Both reported zero live KEM keys. The server released admission and closed its authentication key. The test hashed the live server via `/proc` and rechecked both executables after the trial.

The initial drill and one clean-checkout reproduction each passed within a 60-second limit. The [second run](restore.txt) includes the trace with the directory and temporary filename replaced after exact matching. The runner deleted temporary credentials and the original trace. This was a local drill with one non-root UID on overlayfs and strace 6.13. The operator chose which directory to activate. No power interruption, storage durability, independent custody or production recovery was tested.

## Replay the archived observations

From the documentation checkout with Python 3.12, use Bash. This checks the saved evidence and the distinction between read sites. It does not execute TLS or turn an expected diagnostic failure into a pass.

```bash
set -euo pipefail
ev="$PWD/docs/evidence/leaf-and-restore-0950ecb"
(cd "$ev" && sha256sum --strict -c SHA256SUMS)
python3 -I -B "$ev/replay.py" | cmp - <(head -n 3 "$ev/readback.txt")
python3 -I -B "$ev/test_replay.py" -v
```

With the original private files, `python3 -I -B "$ev/replay.py" --originals "$out"` also verified each log against its report, console and collector exit. The output matched all four lines of `readback.txt`. The public extract omits session identifiers, test material, host paths and raw streams. Each hash identifies bytes, without attesting to authorship.

## Repeat with disposable test identities

Use a clean candidate checkout in `src`, a Python environment with the [pinned dependencies](../../../protocol_v01/requirements.txt), a non-root Linux account, a private writable location below `/tmp`, loopback and permission to trace your own test child. Set `writer` and `control` to the absolute paths to the [retained-style build](../recovery-publication-0950ecb/README.md#repeat-with-new-temporary-identities) of `spiral-lab` and `examples/tls_control`. Set `reader` to an [independent release](../isolated-release-0950ecb/README.md#rebuild) with a different digest. Record actual hashes on each host. Use the same `ev` as above.

```bash
set -euo pipefail
umask 077
sha256sum "$writer" "$control" "$reader"
(cd "$src" && TMPDIR=/tmp timeout -k 5s 60s python3 -B "$ev/restore_pair.py" "$writer" "$reader")
```

For the memory comparison set `pkg` to the extracted Valgrind root and `lib` to the matching loader and debug-enabled glibc directory, as in the [tool comparison](../../CANDIDATE_MEMORY.ko.md#비교-환경과-재현). Keep the output private. The wrapper records every collector exit. The original two TLS-only runs used the observer in the collector. The published adapter also attaches it to the client helper used by the subsequent Spiral run. That helper is unused by the TLS-only case.

```bash
set -euo pipefail
umask 077
out=$(mktemp -d)
echo "$out"
export VALGRIND_LIB="$pkg/usr/libexec/valgrind"
(
  cd "$src"
  run_leaf() {
    local name=$1 kind=$2 scenario=$3 rc=0 start
    local -a extra=()
    if [[ $scenario == tls-only-* ]]; then extra=(--tls-control "$control"); fi
    start=$(date +%s%N)
    timeout -k 5s 75s python -B "$ev/leaf.py" "$kind" --case "$scenario" \
      --binary "$writer" "${extra[@]}" --valgrind "$pkg/usr/bin/valgrind" \
      --loader "$lib/ld-linux-x86-64.so.2" --library-path "$lib" --output "$out/$name" \
      > "$out/$name.out" 2> "$out/$name.err" || rc=$?
    echo "$(( $(date +%s%N) - start ))" > "$out/$name.ns"
    echo "$rc" | tee "$out/$name.exit"
    test -s "$out/$name/result.json"
  }
  run_leaf ed25519 ed25519 tls-only-aes256
  run_leaf rsa2048 rsa2048 tls-only-aes256
  run_leaf spiral rsa2048 success
  for name in ed25519 rsa2048 spiral; do
    test "$(cat "$out/$name.exit")" = 0 || exit 1
  done
)
```

Fresh runs have new identities and can report different stacks. Inspect the new JSON and complete logs separately. The archived reader checks these specific historical files only. The [regression record](regressions.txt) includes the [memory suites](../../CANDIDATE_MEMORY.ko.md#비교-환경과-재현), [previous readback tests](../memory-0950ecb/receive/test_check.py), [six new checks](test_replay.py) and [key suites](../recovery-publication-0950ecb/capture.sh) for each executable. All regression commands exited 0. The strict reader for the six standard controls still returned 1.
