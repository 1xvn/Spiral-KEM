# Release reproducibility across checkout paths

**The two clean Linux builds of [research-0950ecb](https://github.com/1xvn/Spiral-KEM/commit/0950ecb629a9da413b40e06450a16a626f4ead3c) produced different ELF files.**
Neither matches the retained executable or the later rebuild from
[PR #80](../recovery-publication-0950ecb/builds.txt). Both passed the same recovery regressions.
Treat each ELF as a separate artifact when citing a test result.

## Comparison

| `spiral-lab` | Root bytes | ELF bytes | SHA-256 of unmodified ELF |
|---|---:|---:|---|
| Retained in #80 | 37 | 3,605,440 | `9f7cad836a5010cd4f20a3b776db194821de526672d9874d04050b07381998d8` |
| Rebuild in #80 | 49 | 3,605,392 | `316c1642b3b928a3862d281f883d25e2829fdfb2101ba4a447f3d3bfdbd97d03` |
| A, `src-a` | 37 | 3,605,392 | `dc857320b82620cc20a0c357faf650589b1f10f84eb89b08df9e051165e694e9` |
| B, `src-b` | 37 | 3,605,456 | `c39bea7c8844bc66f84e14c58ed88e0d4d9c017b26c9c6e9c9f64636fce4f3af` |

Both historical ELFs were available and their digests matched the archived record.
The earlier report shows the same Cargo arguments, a 600 s timeout wrapper on
the rebuild, elapsed build times of 99 s and 53.45 s, and different compiler log
hashes. The checkout names and lengths differed. The 101 sorted compilation
lines matched after root substitution. The old record does not establish identical
environment variables or cache state.

For A and B only the last byte of the absolute root changed. Two clean detached
worktrees on one Debian 13 x86-64 host used separate empty target directories,
the same offline Cargo cache, Rust/Cargo 1.99.1, GCC 14.2.0 and the
[release profile](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/Cargo.toml#L53-L56).
Cargo.lock SHA-256 was `d696e7f0adeac76f839eee9aaece66f18139876fd6b20374b600b89665b84428`.
The builds ran sequentially with the same 600 s limit. Both exited 0.
[Environment, arguments and original log hashes](environment.txt) ·
[Build A, 55.35 s](a/build.txt) · [Build B, 55.06 s](b/build.txt).
The published compiler logs replace the common parent directory with `<lab>`.

## A confirmed source of different bytes

1. [build.rs](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/build.rs#L4-L33)
   passes the absolute C source path to the compiler. On this host, preprocessing
   [the OpenSSL allocation and free calls](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/native_research/spiral_native.c#L282-L375)
   produced that path as a filename argument at lines 282, 298 and 375.
   [Preprocessor excerpts](environment.txt) show each root.
2. The 18,896-byte C objects differ at just file offset `0xddc` (zero based).
   The path begins at `0xdb8`. Byte 36 changes from `a` to `b`. Comparing copies
   in memory with that path replaced gives identical object bytes.
3. In **both linked ELFs**, the same C path starts at file offset `0x42540`
   in `.rodata`, so the differing byte survives at `0x42564`. This alone rules
   out byte equality for these builds. Four Rust paths under the checkout also
   occur in `.rodata`. Three changed location. No ELF was edited or stripped for
   the comparison.

[ELF and object measurements](comparison.txt) also show different GNU build IDs
and matching `.comment` bytes. Section `.text` grew from 2,180,392 to 2,180,456
bytes. GNU nm reported the same multiset of 3,347 sized `t/T` symbols by
demangled name, type and size, in different order. Their combined address
ranges covered 2,155,892 bytes in both images, counting overlaps once. The
uncovered ranges grew by 64 bytes and contained 64 more `0xcc` bytes in total.
These counts are consistent with layout changes. They do not identify all
uncovered bytes as padding or establish instruction equivalence. The cause of
the ordering difference remains open. No path-remapping fix was tested.

## Regression evidence

| Run | Operations | Recovery | Publication drill | Command exits | Offline readback |
|---|---|---|---|---|---|
| A | [11/11](a/operations.stderr) | [20/20](a/recovery.stderr) | [1/1](a/drill.stderr) | [0, 0, 0](a/runs.txt) | [Passed](a/replay.txt) |
| B | [11/11](b/operations.stderr) | [20/20](b/recovery.stderr) | [1/1](b/drill.stderr) | [0, 0, 0](b/runs.txt) | [Passed](b/replay.txt) |

Each original [A](a/reports.tar.gz) and [B](b/reports.tar.gz) report archive
contains the operations and recovery JSON and stdout. The [existing drill](../recovery-publication-0950ecb/README.md)
requires the injected restore to exit 1, verified in [A](a/restore.exit) and
[B](b/restore.exit). Both tests used disposable identities and loopback.
Each script saw the same binary hash before and after execution. These tests
cover recovery behavior only.

## Replay the records

From this documentation checkout, with the candidate available locally, use
Bash 4+, Git, GNU coreutils, `cmp` and Python 3.12. This checks the saved files,
the ELF hashes in the reports and the test results. The four ELF files and
intermediate build objects are outside the repository.

```bash
set -euo pipefail
ev="$PWD/docs/evidence/release-elf-0950ecb"
prev="$PWD/docs/evidence/recovery-publication-0950ecb"
lab=$(mktemp -d)
git worktree add -q --detach "$lab/src" 0950ecb629a9da413b40e06450a16a626f4ead3c
trap 'git worktree remove "$lab/src"; rmdir "$lab"' EXIT
(cd "$ev" && sha256sum -c --strict SHA256SUMS)
for i in a b; do
  python3 -I -B "$prev/replay.py" "$lab/src" --local "$ev/$i" | cmp - "$ev/$i/replay.txt"
  hash=$(awk 'NR==3 {print $1}' "$ev/$i/environment.txt")
  grep -E "^${i^^} bytes [0-9]+ sha256 $hash$" "$ev/comparison.txt"
done
```

## Build the pair independently

Use the [Linux drill prerequisites](../recovery-publication-0950ecb/README.md#repeat-with-new-temporary-identities)
and GNU binutils. Run in Bash as a non-root user with Python 3.12,
the [pinned Python packages](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_v01/requirements.txt)
and Rust 1.99.1 available. Start from the documentation checkout. Keep the
worktrees to inspect the ELF files. Different parent paths can change the
numbers, including path offsets and output hashes.

```bash
set -euo pipefail
umask 077
ev="$PWD/docs/evidence/release-elf-0950ecb"
prev="$PWD/docs/evidence/recovery-publication-0950ecb"
lab=$(mktemp -d)
printf 'Lab directory %s\n' "$lab"
pin=0950ecb629a9da413b40e06450a16a626f4ead3c
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS RUSTC_WRAPPER CFLAGS
for i in a b; do git worktree add -q --detach "$lab/src-$i" "$pin"; done
# Populate an empty dependency cache before the offline builds, if necessary.
rustup run 1.99.1 cargo fetch --locked --manifest-path "$lab/src-a/protocol_rust/Cargo.toml"
for i in a b; do
  (
    cd "$lab/src-$i"
    export LC_ALL=C TZ=UTC CARGO_NET_OFFLINE=true
    test "$(git rev-parse HEAD)" = "$pin"
    test -z "$(git status --porcelain)"
    test ! -e protocol_rust/target
    echo 'd696e7f0adeac76f839eee9aaece66f18139876fd6b20374b600b89665b84428  protocol_rust/Cargo.lock' | sha256sum -c -
    timeout -k 5s 600s rustup run 1.99.1 cargo build --release --locked -j 2 \
      --manifest-path protocol_rust/Cargo.toml --target-dir protocol_rust/target \
      --bin spiral-lab --example tls_control
    sha256sum protocol_rust/target/release/spiral-lab
  )
done
python3 -I -B "$ev/compare.py" "$lab/src-a" "$lab/src-b" | tee "$lab/comparison.txt"
for i in a b; do
  src="$lab/src-$i"
  cc -E -P -std=c11 -O2 "$src/protocol_rust/../native_research/spiral_native.c" | grep -F "$src/"
  bash "$prev/capture.sh" "$src" "$src/protocol_rust/target/release/spiral-lab" "$lab/test-$i"
  python3 -I -B "$prev/replay.py" "$src" --local "$lab/test-$i"
done
```

[compare.py](compare.py) exits 0 when comparison completes, including when
the images differ. Read the `identical` field for the byte verdict. With both
historical build trees available, append their roots in retained then rebuild
order. The script reads filenames and hashes from disk without executing the
inspected binaries.
