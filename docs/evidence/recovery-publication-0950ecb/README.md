# Recovery after a directory sync error on research-0950ecb

**Passed on two local release executables built from [0950ecb](https://github.com/1xvn/Spiral-KEM/commit/0950ecb629a9da413b40e06450a16a626f4ead3c).**
A restored signing key was visible when the parent directory sync failed. The CLI
reported failure. The drill left that generation inactive and restored the two
approved keys to a fresh directory. One 64-byte echo and authenticated CLOSE
succeeded there. A new connection with a revoked pin failed before client KEM work.

The [candidate CI receipt](../release-0950ecb/functional-receipt.json) records
hashes for two key suites. The [earlier fault injection](../../../protocol_rust/evidence/recovery_publication_20261124/receipt.txt)
used another revision. The [OCI restore](../restore-0950ecb/README.md) and
[rollback after traffic](../post-traffic-rollback/README.md) exercised successful
connections. Here the question was whether the candidate could report failure
after a file became visible, and whether the documented recovery procedure still worked.

## What ran

On 2026-12-20 UTC, each executable ran each suite once under a non-root UID on
Debian 13 x86-64, Linux 6.18.64, overlayfs, Python 3.12.14 and strace 6.13.
Both builds used Rust 1.99.1, the locked dependencies and the default release
profile. [Build commands, exit codes and tool versions](builds.txt).

| Executable | SHA-256 of `spiral-lab` | Input and exit records | Original suite reports |
|---|---|---|---|
| Retained, matching the [candidate memory record](../memory-0950ecb/summary.json) | `9f7cad836a5010cd4f20a3b776db194821de526672d9874d04050b07381998d8` | [Source and tools](retained/environment.txt) · [Runs](retained/runs.txt) | [JSON and stdout](retained/reports.tar.gz) · [Checksums](retained/SHA256SUMS) |
| Clean rebuild of the same tree | `316c1642b3b928a3862d281f883d25e2829fdfb2101ba4a447f3d3bfdbd97d03` | [Source and tools](rebuilt/environment.txt) · [Runs](rebuilt/runs.txt) | [JSON and stdout](rebuilt/reports.tar.gz) · [Checksums](rebuilt/SHA256SUMS) |

The executables differed in size and contained their respective absolute source
paths. The full cause of the byte differences is undetermined. The comparison
establishes reproducible behavior on these two builds. Each `runs.txt` row gives
the script, timeout in seconds, exit code, and executable hashes before and after.
GNU timeout allows five more seconds before a forced kill.

| Suite | Limit | Retained tests / exit | Rebuilt tests / exit |
|---|---:|---|---|
| Key operations | 120 s | [11/11 · 0](retained/operations.stderr) | [11/11 · 0](rebuilt/operations.stderr) |
| Key recovery | 180 s | [20/20 · 0](retained/recovery.stderr) | [20/20 · 0](rebuilt/recovery.stderr) |
| Directory sync failure | 60 s | [1/1 · 0](retained/drill.stderr) | [1/1 · 0](rebuilt/drill.stderr) |

### Why the restore exited 1

1. The [drill](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/recovery_publication_drill.py#L20-L48)
   derived the approval fingerprints from the original signing pin and TLS leaf
   public key before backup. It encrypted the two roles separately and unlinked
   the original private files. All identities were disposable.
2. After [archive and fingerprint checks](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/src/key_backup.rs#L125-L147),
   the [writer](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/src/keyfiles.rs#L201-L230)
   syncs the temporary file, publishes with `RENAME_NOREPLACE` and syncs the parent.
   Each trace shows the first sync returning 0 and the second returning injected
   `EIO` on that directory. The trace covers only `fsync`. The rename follows from
   the code path and the observed destination. Rust maps the [I/O error](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/src/error.rs#L24-L28)
   to `Transport`. The failed command and the successful test have different exit codes.
3. The [partial directory checks](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/recovery_publication_drill.py#L49-L72)
   found only `auth.bin`. A diagnostic retry at that name failed and preserved the
   inode and approved fingerprint. The harness never tried to publish TLS there
   or start a service from that directory. A retired backup was rejected against
   the approved fingerprint in the new directory before both approved roles were restored.
4. The [loopback checks](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/key_recovery_tests.py#L256-L275)
   and [client byte comparison](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/src/main.rs#L346-L374)
   require both endpoints to exit 0, report one message, authenticated CLOSE and
   zero live keys, and the server to report admission released and the signing key
   closed. The [revocation control](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/recovery_publication_drill.py#L73-L93)
   requires both endpoints to fail, zero client KEM jobs and zero live server keys.
   These endpoint checks are assertions in the pinned test. Individual endpoint
   reports and fingerprints were temporary.

| Run | Observed sync calls | Injected `auth-restore` | Drill observations |
|---|---|---|---|
| Retained | [Trace](retained/fsync.log) | [Exit 1](retained/restore.exit) · [stdout](retained/restore.stdout) · [stderr](retained/restore.stderr) | [Four stages](retained/drill.stdout) |
| Rebuilt | [Trace](rebuilt/fsync.log) | [Exit 1](rebuilt/restore.exit) · [stdout](rebuilt/restore.stdout) · [stderr](rebuilt/restore.stderr) | [Four stages](rebuilt/drill.stdout) |

### Replay the saved records

From a clean checkout of this documentation with the candidate commit available,
use Bash, Git, GNU coreutils, `cmp` and Python 3.12. This offline check starts no services.

```bash
set -euo pipefail
ev="$PWD/docs/evidence/recovery-publication-0950ecb"
lab=$(mktemp -d)
git worktree add --quiet --detach "$lab/src" 0950ecb629a9da413b40e06450a16a626f4ead3c
trap 'git worktree remove "$lab/src"; rmdir "$lab"' EXIT
(cd "$ev" && sha256sum -c SHA256SUMS)
python3 -I -B "$ev/replay.py" "$lab/src" | cmp - "$ev/replay.txt"
cat "$ev/replay.txt"
```

The [reader](replay.py) checks the nested manifests, reads the four named report
files in memory, reuses the [candidate CI reader](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/ci/evidence.py#L81-L99)
for exact test identities and counts, and compares the JSON, stdout, source
inventories, executable hashes, exits and trace. [Saved output](replay.txt) includes
six altered records rejected in memory after the checksums pass.

### Repeat with new temporary identities

Run as a non-root Linux user with loopback, a writable private test area under
`/tmp`, GNU tar, Bash, Rustup, a C compiler, OpenSSL development headers, pkg-config,
Python 3.12 with venv, and strace with syscall injection permitted for child processes.
Use a clean documentation checkout with the candidate revision available.

```bash
set -euo pipefail
umask 077
ev="$PWD/docs/evidence/recovery-publication-0950ecb"
lab=$(mktemp -d)
printf 'Local test directory %s\n' "$lab"
git worktree add --quiet --detach "$lab/src" 0950ecb629a9da413b40e06450a16a626f4ead3c
python3.12 -m venv "$lab/venv"
export PATH="$lab/venv/bin:$PATH"
python3 -m pip install -r "$lab/src/protocol_v01/requirements.txt"
rustup toolchain install 1.99.1 --profile minimal
(
  cd "$lab/src"
  timeout -k 5s 600s rustup run 1.99.1 cargo build --release --locked -j 2 \
    --manifest-path protocol_rust/Cargo.toml --target-dir protocol_rust/target \
    --bin spiral-lab --example tls_control
)
bash "$ev/capture.sh" "$lab/src" "$lab/src/protocol_rust/target/release/spiral-lab" "$lab/result"
python3 -I -B "$ev/replay.py" "$lab/src" --local "$lab/result"
```

[Capture](capture.sh) passes the ELF explicitly to the unmodified tests and
forwards the drill's strace arguments, streams and exit status while saving the
trace before test cleanup. The fresh output directory keeps the reports.
The local check allows a different ELF digest and random temporary names.
Remove the temporary worktree with `git worktree remove "$lab/src"` after review.

**Scope.** The [operator procedure](../../../protocol_rust/KEY_RECOVERY.md#rehearse-a-published-file-with-uncertain-durability)
keeps the uncertain generation inactive. The application reports the error.
This exercise covers one UID and a simulated syscall failure. Power loss,
post-crash persistence, separate custodians, automatic quarantine, secure erasure
and production recovery remain unverified. The strict memory failure and open
constant-time and security assessments still apply.
