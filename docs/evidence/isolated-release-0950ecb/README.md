# Independent release build directories on Linux

We used [candidate 0950ecb](https://github.com/1xvn/Spiral-KEM/commit/0950ecb629a9da413b40e06450a16a626f4ead3c)
in all builds. The [merged comparison](../remapped-release-0950ecb/README.md)
made B2 and C depend on A's absolute path to five Cargo patches. The
[manifest](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/Cargo.toml#L69-L74)
and the release code are unchanged.

| Experiment | What the builds read | Result within the experiment |
|---|---|---|
| `build` | Original recipe. A and B used separate external patch paths. B2 and C used A's patch paths. | [A = B2 = C, B differs](control.txt) |
| `independent` | Same three-root prefix map pattern, separate copies of the five patch sources under each Cargo package. | Both matched `dda34d04f3110b6875580a2bf249356601a9cc33ac3bda000b71b6356c301705` |
| `final` | Separate copies and one GCC macro path map per checkout. No Rust path maps. | Both matched `312b0bb341c17f935788d0aeb6d539ca9e0800922834144b2b80c7da2133d0fd` |

[Build records](builds.txt) include per-run SHA-256, build IDs, section sizes,
times, Cargo path excerpts and exits. [Compiler observations](compiler.txt)
show the actual Rust source arguments and metadata. `git archive` exports
`third_party/rustcrypto` from the fixed revision into each checkout's
`protocol_rust/target/patches`. The script verifies the contents against
the checkout and passes five `--config` overrides. Absolute overrides still
exist on the Cargo command line. The compiler receives relative Rust source
filenames such as `target/patches/digest/src/lib.rs`. The generated directory
is disposable and must be recreated after cleaning the target.

These runs used one Debian 13 Linux 6.18.64 x86-64 host, Rust/Cargo 1.99.1,
GCC 14.2.0, rust-lld 23.1.1, a common offline registry cache and
`Cargo.lock` SHA-256 `d696e7f0adeac76f839eee9aaece66f18139876fd6b20374b600b89665b84428`.
The [tool versions](../remapped-release-0950ecb/environment.txt) match the
previous study. Some builds overlapped, so elapsed times include contention
and tracing. Each measured build started with an empty target and a 600 s
limit. All comparisons use unmodified `spiral-lab` bytes. No digest is
promised across machines, caches, compiler versions or system libraries.
The original retained release remains a separate artifact.

## Rebuild

Follow the [cache and test prerequisites](../remapped-release-0950ecb/README.md#repeat-with-fresh-builds).
Run each recipe from a clean documentation checkout. Each prints its private
lab path. Keep raw exec traces private. The first script is the previous
four-build control. The second runs the two final builds.

```bash
set -euo pipefail
bash docs/evidence/remapped-release-0950ecb/rebuild.sh
bash docs/evidence/isolated-release-0950ecb/independent.sh
```

To reproduce the intermediate pair, replace `unset RUSTFLAGS` and the per-root
CFLAGS in a scratch copy of the final recipe with the `roots`, `RUSTFLAGS`
and `CFLAGS` definitions from the control. Keep both checkout-local patch copies.
For that pair, the second capture was missing from the first transcript.
We ran the same `check_build` function separately against that preserved
binary, verified its hash before and after the suites and repeated `cmp`.
An earlier development wrapper incorrectly tried to create the first build
directory twice. We excluded that incomplete attempt and used fresh worktrees
for the corrected final script.

Each completed build passed 11 key management cases, 20 recovery cases and
one publication drill with exits 0/0/0. The intentionally failed restore
inside the drill returned 1.

## File sync before publication

The [existing procedure](../recovery-publication-0950ecb/README.md) covers a
parent directory sync failure **after** publication. The [new control](file_sync.py)
injects one `EIO` into the temporary auth file's first `fsync`. On the retained
candidate ELF `9f7cad836a5010cd4f20a3b776db194821de526672d9874d04050b07381998d8`,
the restore exited 1 and the inactive directory was empty, including hidden
entries. A retry without injection at the same destination matched the approved
public fingerprint and passed the private file checks. [One test passed](file-sync.txt),
exit 0. The test uses disposable identities under one UID. It covers neither a
power cut nor production recovery.

From the documentation checkout, set `src` to a clean candidate worktree
containing a built `protocol_rust/target/release/spiral-lab`. Use the
[Linux prerequisites](../recovery-publication-0950ecb/README.md#repeat-with-new-temporary-identities).

```bash
test_file="$PWD/docs/evidence/isolated-release-0950ecb/file_sync.py"
(cd "$src" && timeout -k 5s 60s python3 -B "$test_file")
```

## One TLS-only precision control

**Strict memory checks still fail.** The [earlier observations](../../CANDIDATE_MEMORY.ko.md)
include two Memcheck versions and a separate instrumented build. This trial
kept the original release `tls_control` binary, loader, glibc 2.41 and
Valgrind 3.24.0. It explicitly set `--expensive-definedness-checks=yes`.
The earlier command omitted this flag and the tool lists `auto` as its default.
This comparison uses the historical baseline and one new connection.

The candidate collector completed TLS 1.3 with `TLS_AES_256_GCM_SHA384`,
one 120-byte echo and TLS shutdown over loopback. The [new observation](precision.json)
records exit 99 and three errors in two contexts. The collector exited 1.
[Log excerpts and both hashes](precision.txt) show the same writev and decrypt
contexts. Lines 7–47 of both original logs matched after PID removal.
The origin reported at `eddsa_digest` identifies a stack allocation. This trial
cannot establish which code caused the undefined state or rule out a diagnostic
artifact. We kept the full logs private.

To repeat on a host with the matching extracted Valgrind and glibc packages,
set `VG` to the absolute Valgrind executable, `VALGRIND_LIB` to its tool directory
and `LIB` to the directory with the matching loader and debug-enabled glibc.
Use a new output directory. Compare hashes before attributing any result to
the retained binary. The script preserves the collector status.

```bash
(
set -eu
umask 077
cd "$src"
export VG VALGRIND_LIB
work=$(mktemp -d)
echo "$work"
printf '%s\n' '#!/bin/bash' 'exec "$VG" --expensive-definedness-checks=yes "$@"' > "$work/precise"
chmod 700 "$work/precise"
sha256sum protocol_rust/target/release/examples/tls_control
timeout -k 5s 75s python -B protocol_rust/memcheck.py --case tls-only-aes256 \
  --binary "$PWD/protocol_rust/target/release/spiral-lab" \
  --tls-control "$PWD/protocol_rust/target/release/examples/tls_control" \
  --valgrind "$work/precise" --loader "$LIB/ld-linux-x86-64.so.2" \
  --library-path "$LIB" --output "$work/mem"
)
```

## Offline regression replay

The [regression archive](regressions.tar.gz) contains only the existing
publication checker's allowlisted reports, traces and manifests for the eight
completed builds. Use Bash and Python 3.12 in the documentation checkout.
The commands verify test results and the corresponding recorded ELF hashes.
Recomputing the actual ELF digests requires the local builds.

```bash
set -euo pipefail
umask 077
ev="$PWD/docs/evidence/isolated-release-0950ecb"
prev="$PWD/docs/evidence/recovery-publication-0950ecb"
(cd "$ev" && sha256sum -c --strict SHA256SUMS)
tmp=$(mktemp -d)
git worktree add -q --detach "$tmp/candidate" 0950ecb629a9da413b40e06450a16a626f4ead3c
tar -xzf "$ev/regressions.tar.gz" -C "$tmp"
for run in build/{a,b,b2,c} independent/{a,c} final/{a,c}; do
    python3 -I -B "$prev/replay.py" "$tmp/candidate" --local "$tmp/$run"
    digest=$(awk 'NR==3 {print $1}' "$tmp/$run/environment.txt")
    awk -v group="${run%/*}" -v name="${run#*/}" -v digest="$digest" '
      NF == 1 {active = ($1 == group)}
      active && $1 == name && $2 == "ELF" {n++; if ($3 != digest) exit 1}
      END {if (n != 1) exit 1}' "$ev/builds.txt"
done
git worktree remove "$tmp/candidate"
```
