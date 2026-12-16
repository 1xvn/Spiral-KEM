# Restored test identity on OCI, verified from WSL

**One verified echo and authenticated CLOSE on both endpoints.** The
[submitted receipt](Spiral-restored-wsl-oci-0950ecb.json) covers one fresh
test identity on [0950ecb629a9da413b40e06450a16a626f4ead3c](https://github.com/1xvn/Spiral-KEM/commit/0950ecb629a9da413b40e06450a16a626f4ead3c).
The client kept the CA and pin it received before backup. The server used
the original certificate chain and the two restored private files.
Identity continuity here spans this single drill. There was no connection
before backup and no reuse of an earlier isolation run's identity.

## Evidence and scope

The [runner](restore.py) generated a one-hour fixture in a private temporary
directory on OCI. WSL validated the public bundle and acknowledged its
fingerprints over SSH before backup. Following the [recovery procedure](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/KEY_RECOVERY.md),
the runner created a separate recovery key, encrypted each role's backup,
unlinked the two original private files and restored into a new directory
using the pre-backup expected fingerprints. The [candidate implementation](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/src/key_backup.rs#L75-L149)
checks the role and recovered public fingerprint before publication.

| Check | Recorded result |
|---|---|
| SHA-256 of raw Ed25519 public key | `13731014c176ae5220af66aa6bd91ad836e0ff2fbcde06faa8f4a12eaa89cceb` before and after |
| SHA-256 of TLS leaf DER SubjectPublicKeyInfo | `a5be95d99a0c2f27edd6156b62d600751adda395650bfeda982ede49d51429c9` before and after |
| Public trust | `trust_before == trust_used`, including CA, pin file, leaf and chain digests. Pin valid at run time. Both restore commands supplied the original role-specific digest. |
| Authentication and data | Same session ID, transcript and channel binding digests. One 64-byte DATA request and matching response. Both endpoints reported authenticated CLOSE. |
| Cleanup | Server released admission and closed the signing key. Server/client executed 2/1 KEM jobs, rejected 0/0, live keys 0/0. Both reported temporary directory removal. |

Authentication follows from the successful [TLS 1.3 configuration](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/src/transport.rs#L256-L295),
[name and pin loading](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/src/main.rs#L281-L304),
[signature and Finished checks](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/src/handshake.rs#L288-L324),
[server echo](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/src/main.rs#L488-L490)
and [client byte comparison](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/src/main.rs#L357-L374).
These are source-level prerequisites. The receipt does not independently
trace each handshake step or report a cipher suite. The run used server
authentication without client certificates.

## Run and limits

The controller recorded 2026-12-16 04:37:44.589–04:37:46.892 UTC. Both
Ubuntu 24.04 builds exited 0 with Rust and Cargo 1.99.1, GCC 13.3.0,
OpenSSL CLI 3.0.13, OpenSSH 9.6p1, Python 3.12.3 and cryptography 50.0.2.
The SSH forward connected WSL loopback port 48574 to OCI loopback port 39401.
Each endpoint used one worker. The receipt preserves normalized command
arguments, tool versions, Git tree, source snapshot, lock and runner digests.

| Process | Reported release ELF SHA-256 | Elapsed / limit (s) | Exit |
|---|---|---:|---:|
| OCI AArch64 server | `34e24152f6f28a87acc963f1f39e116ebc98e195027243ffab91f6c29e516969` | 0.250272 / 60 | 0 |
| WSL2 x86-64 client | `265c9dd1824673c5b8f948aca5fdd8ec88cc00fadeadd9dd6ec133569c97bafe` | 0.202722 / 40 | 0 |
| Remote worker | Included in SSH execution | 0.704581 / 120 | SSH returned 0 |
| WSL controller | `controller_exit` records the SSH child | 2.303120 / 150 | Outer shell unrecorded |

All nine administrative commands exited 0. Each had a 5 s timeout.
Accept had a 10 s limit. The receipt omits individual durations for these
steps and for setup (1,800 s per host). Execution times overlap.

## Offline verification

From a clean documentation checkout with the candidate Git object, use
Linux, Bash, Git, GNU coreutils and Python 3.12. No connection is opened.

```bash
set -euo pipefail
ev="$PWD/docs/evidence/restore-0950ecb"
lab=$(mktemp -d)
git worktree add --quiet --detach "$lab/src" 0950ecb629a9da413b40e06450a16a626f4ead3c
(cd "$ev" && sha256sum -c SHA256SUMS && sha256sum -c Spiral-restored-wsl-oci-0950ecb.json.sha256)
python3 -I -B "$ev/restore.py" check "$ev/Spiral-restored-wsl-oci-0950ecb.json"
python3 -I -B "$ev/replay.py" "$lab/src" > "$lab/replay.txt"
cmp "$ev/replay.txt" "$lab/replay.txt"
git worktree remove "$lab/src"
```

The [submitted checksum](Spiral-restored-wsl-oci-0950ecb.json.sha256)
matches the receipt. The [additional check](replay.py) uses the original
validator, checks the clean candidate snapshot (188 selected files and
Cargo.lock), reconstructs seven CLI stdout digests and compares the two
`auth-public` digests with each other. The raw public key needed to
reconstruct those two lines is absent. [Replay output](replay.txt) shows
18 rejected changes to parsed copies. The checks and output comparison
exited 0. These controls are offline tests of the evidence reader.

The [manifest](SHA256SUMS) checks file integrity only. The receipt contains
the runner's observations. The host ELFs, trust files and endpoint output
streams were unavailable for independent hashing. The record cannot attest
to a host or operator, separate custody, secure media erasure, rollback or
production recovery. The strict memory failure remains open.

## Repeating the drill with a new fixture

Use approved test hosts with Rust 1.99.1, Git, a C toolchain, OpenSSL
development files, pkg-config, Python with venv and an existing verified
SSH alias from WSL. As a non-root user in this directory, run
`python3 -I -B restore.py setup oci` on OCI and
`python3 -I -B restore.py setup wsl` on WSL. Enter the printed directory
basenames and the existing SSH alias on WSL.

```bash
set -euo pipefail
read -r -p 'OCI_LAB basename ' OCI_LAB
read -r -p 'WSL_LAB basename ' WSL_LAB
read -r -p 'Verified OCI SSH alias ' target
cd "$HOME/$WSL_LAB"
timeout -k 5s 150s .venv/bin/python -I -B run.py run --target "$target" --oci-lab "$OCI_LAB"
```

Only the printed public JSON and its checksum are intended for review.
Fresh runs have different keys, identifiers, digests and timings.
Keep the lab directories and SSH logs private.

## Separate candidate regressions

[Local test output](regressions.txt) records 11 key operations, 20 recovery
tests and 13 cross-host contract tests, all passing with exit 0 on Debian
13 x86-64 and Python 3.12.14. The last suite checks reporting contracts
offline. Local release SHA-256 was
`0a3cad2e855986d68011c43643f03c4c376594dbc5c5e22d0e54082e66d4b38b`
before and after. To repeat, start in a disposable clean candidate checkout
under a user-owned private directory with a sibling build directory available.
Use a Python environment with the candidate's protocol_v01 requirements.

```bash
set -euo pipefail
umask 077
rustup run 1.99.1 cargo build --release --locked -j 1 --manifest-path protocol_rust/Cargo.toml --target-dir ../target --bin spiral-lab
binary=$(realpath ../target/release/spiral-lab)
out=$(mktemp -d "$HOME/restore-checks.XXXXXXXX")
mkdir "$out/tmp"
export TMPDIR="$out/tmp"
sha256sum "$binary"
for name in key_ops_tests key_recovery_tests; do
  timeout -k 5s 180s python3 -B "protocol_rust/$name.py" --binary "$binary" --json "$out/$name.json"
done
timeout -k 5s 180s python3 -B -m unittest discover -s protocol_rust/validation -p test_cross_host_smoke.py -v
sha256sum "$binary"
```
