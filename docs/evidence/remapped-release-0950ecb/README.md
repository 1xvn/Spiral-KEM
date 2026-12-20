# When three Linux release builds matched

**Three unmodified `spiral-lab` ELF files were byte-identical on one Debian 13
x86-64 host** when the compiler path maps and the source directories of all
five local Cargo patches were held fixed. Mapping source filenames alone left
two different ELFs. The [default build comparison](../release-elf-0950ecb/README.md)
and the [previously retained hashes](../recovery-publication-0950ecb/builds.txt)
still stand. Neither hash observed here matches any of those four binaries.

All runs used [0950ecb](https://github.com/1xvn/Spiral-KEM/commit/0950ecb629a9da413b40e06450a16a626f4ead3c),
the same [release profile and patch list](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/Cargo.toml#L53-L74),
Rust and Cargo 1.99.1, GCC 14.2.0, rust-lld 23.1.1, one offline dependency
cache and an empty target directory per build. The lockfile SHA-256 was
`d696e7f0adeac76f839eee9aaece66f18139876fd6b20374b600b89665b84428`.
[Tool hashes and flags](environment.txt) · [Build exits, times and link controls](runs.txt) ·
[ELF and object measurements](measurements.txt).

| Run | Checkout and patch sources | Build seconds | ELF bytes | `.text` bytes | GNU build ID | ELF SHA-256 |
|---|---|---:|---:|---:|---|---|
| A | `src-a`, its own patches | 66.470 | 3,605,456 | 2,180,456 | `d51186a99a6c6b480017c18a91232e15efabd359` | `5b5d94d2dd1e90042bb45fd9a0413c37f4b85bd972fb44b322cb70454a5b58bf` |
| B | `src-b`, its own patches | 62.295 | 3,605,376 | 2,180,392 | `2d7a259bb23e8e317464d234af56a16e0fb9219e` | `1328f76e70f848481e2fa6adc7323eeb0eaa7d7f7739c3c5ea9ab896052f6204` |
| B2 | `src-b`, A's patches | 75.620 | 3,605,456 | 2,180,456 | `d51186a99a6c6b480017c18a91232e15efabd359` | `5b5d94d2dd1e90042bb45fd9a0413c37f4b85bd972fb44b322cb70454a5b58bf` |
| C | `third-checkout`, A's patches | 74.779 | 3,605,456 | 2,180,456 | `d51186a99a6c6b480017c18a91232e15efabd359` | `5b5d94d2dd1e90042bb45fd9a0413c37f4b85bd972fb44b322cb70454a5b58bf` |

Each build exited 0. Times include `strace` and the `tls_control` example.
The hashes and comparisons cover `spiral-lab`. The recovery checks ran separately.

## What changed

1. **Filenames.** A and B differed in the last byte of their checkout roots.
   Both received identical lists of GCC `-fmacro-prefix-map` and Rust
   `--remap-path-prefix` options, including the third path in advance. In all
   four builds the 18,872-byte `spiral_native.o` had SHA-256
   `f4689a1f27273c71693c71d174ab857a48134fd6ee8781d2aaa1e8455732e526`.
   None of the three checkout roots remained in the object or ELF. One C
   macro path and four Rust paths in `.rodata` used `/spiral-src`. The files
   were compared without postprocessing.
2. **Link inputs.** All 39 files under `release/build/*/out` matched by
   relative path and digest. Of 99 `release/deps/*.rlib` files, 92 matched.
   The differences covered the five local patches, `sha2` and
   `spiral_protocol`. Cargo resolved the patches under different absolute
   roots. The recorded `rustc -C metadata` values changed, including the one
   for `spiral_lab`. Compare the actual [A link](link-a.txt) and [B link](link-b.txt).
   Each has 152 arguments counting argv[0]. Only the checkout, Rustup root,
   temporary Rust linker directory and GCC resolution filename are replaced
   in these transcripts. The object names and order are intact.
3. **Layout control.** Among the 92 `spiral_lab-*.o` inputs the object defining
   `__rustc::__rust_alloc` was number 29 in A and number 1 in B (one-based,
   checked with `nm -A -CS --defined-only`). In both ELFs `.text` started
   at address `0xb6a00`. Each had 3,347 sized `t/T` entries, with different
   demangled name multisets and order. Sixteen file-backed sections differed
   in content. The [link-only replays](runs.txt) first reproduced each original
   ELF byte for byte. Moving only that one object from 29 to 1 in A reduced
   `.text` by 64 bytes and moved the allocator from `0xd23d0` to `0xb6af0`.
   Moving it from 1 to 29 in B reversed those changes. Each new `.text` hash
   still differed from its opposite control. Link order accounts for the
   observed size shift. It does not explain every byte of the 80-byte file
   size gap. The link-only outputs were never used for the functional tests.
4. **Shared sources.** We preserved B's target, then built B2 from an empty
   target in the same checkout. The only added Cargo arguments set five
   `patch.crates-io` paths to the identical pinned sources in A. C used
   the same overrides at a third clean checkout (46 root bytes versus 37).
   A, B2 and C matched in all 99 libraries, the normalized linker arguments,
   input object digest sequence, ELF sections, symbol order, build ID and
   complete ELF. This establishes a sufficient recipe for these builds.
   It does not isolate which patches are necessary or establish a portable
   digest when the shared path, flags, toolchain, host or cache changes.

The link-only control used passive copies of temporary Rust objects during
the original links. We reconstructed the temporary `spiral_protocol` and `ring`
archives from the corresponding target rlibs with `ar t`, `ar x` and `ar crsD`,
keeping native `.o` members in order and excluding `.rcgu.o`. We redirected
temporary, output and relocated target paths and ran the recorded linker.
Baseline equality was required before changing input position. The temporary
objects, unfiltered process traces and ELFs are outside this repository.
The fresh build procedure below reproduces the main comparison and does
not retain temporary objects for additional link-only trials.

## Replay the saved recovery checks

Every build passed 11 key operations, 20 recovery tests and one publication
drill. Suite exits were 0/0/0. The deliberately failed restore exited 1 after
a successful file sync and injected parent directory `EIO`. Each drill kept
the partial generation inactive, checked fresh recovery, echo and authenticated
close, and rejected a revoked pin. These were single-UID local tests. They
do not establish power-loss durability. See the [drill contract](../recovery-publication-0950ecb/README.md)
and the [four sets of reports, traces and manifests](recovery.tar.gz).

From a clean documentation checkout with Python 3.12 and the candidate Git
object available, run the following in Bash. This rechecks the original
reports against the candidate and the published hash table without any build
or network session.

```bash
set -euo pipefail
ev="$PWD/docs/evidence/remapped-release-0950ecb"
drill="$PWD/docs/evidence/recovery-publication-0950ecb"
(cd "$ev" && sha256sum -c --strict SHA256SUMS)
lab=$(mktemp -d)
git worktree add -q --detach "$lab/src" 0950ecb629a9da413b40e06450a16a626f4ead3c
tar -xzf "$ev/recovery.tar.gz" -C "$lab"
for name in a b b2 c; do
    dir="$lab/$name"
    python3 -I -B "$drill/replay.py" "$lab/src" --local "$dir" | cmp - "$dir/replay.txt"
    elf=$(awk 'NR == 3 {print $1}' "$dir/environment.txt")
    awk -v name="$name" -v hash="$elf" '
      $1 == name && $2 == "source" {wanted = 1}
      wanted && $1 == "ELF" {count++; if ($3 != hash) exit 1; wanted = 0}
      END {if (count != 1) exit 1}' "$ev/measurements.txt"
    echo "$name verified $elf"
done
git worktree remove "$lab/src"
```

## Repeat with fresh builds

Use a non-root Linux account and the [drill prerequisites](../recovery-publication-0950ecb/README.md#repeat-with-new-temporary-identities),
GNU binutils, Python 3.12 with the [candidate requirements](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_v01/requirements.txt)
and Rust 1.99.1. Populate the Cargo cache first if needed. Run from the
documentation checkout. The [build script](rebuild.sh) collects the same
stepwise commands in one place. Each build has a 600 s timeout with 5 s
termination grace. The three suite limits are 120, 180 and 60 s per build.

```bash
set -euo pipefail
ev="$PWD/docs/evidence/remapped-release-0950ecb"
pin=0950ecb629a9da413b40e06450a16a626f4ead3c
prep=$(mktemp -d)
git worktree add -q --detach "$prep/src" "$pin"
rustup run 1.99.1 cargo fetch --locked --manifest-path "$prep/src/protocol_rust/Cargo.toml"
git worktree remove "$prep/src"
bash "$ev/rebuild.sh" | tee "$prep/build.log"
lab=$(sed -n 's/^Lab directory //p' "$prep/build.log")
python3 -I -B "$ev/inspect_builds.py" "$lab" | tee "$lab/measurements.txt"
```

The [inspection script](inspect_builds.py) expects the observed Linux
rustup/rust-lld layout and GNU tools. Use `--link a` or `--link b` to view
the corresponding command. It reports the A/B comparison independently
and requires A, B2 and C to match. The original checkout locations affect
the literal flag strings, so compare runs within one lab. The script retains
the lab for inspection. Treat the raw traces as private.
