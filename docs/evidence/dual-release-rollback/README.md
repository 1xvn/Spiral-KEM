# OCI restored an earlier release and test identity for a WSL client

**One cold rollback passed.** The server ran [2605059a9545741d0f1764966408c30dfa3a1048](https://github.com/1xvn/Spiral-KEM/commit/2605059a9545741d0f1764966408c30dfa3a1048)
before and after a planned startup failure of [0950ecb629a9da413b40e06450a16a626f4ead3c](https://github.com/1xvn/Spiral-KEM/commit/0950ecb629a9da413b40e06450a16a626f4ead3c).
Both clients ran `0950ecb`. The [earlier two-host drill](../cross-host-rollback-0950ecb/README.md)
changed only the test identity. This drill changed both the server executable and the identity.

## What ran

The [archive](Spiral-dual-rollback-wsl-oci.tar.gz) and [checksum](Spiral-dual-rollback-wsl-oci.tar.gz.sha256)
cover run `de609026bc2ec4cb97f903d22b706f5f` on 2026-12-19, 09:50:20–09:50:23 UTC.
The [plan](collector/limits.json) allowed one attempt, one worker per endpoint and
one 64-byte request and response per successful connection. OCI Ubuntu 24.04 AArch64
took 1.019534 s of 120 s within the WSL2 Ubuntu 24.04 x86-64 controller's 2.566460 s
of 150 s. Both exited 0. These times exclude setup. Each of the three builds
finished within 1,800 s and recorded exit 0 for the build and 13 contract tests
with a 60 s test limit. The [builder](collector/builds.py#L48-L103) used
`rustup run 1.99.1 cargo build --release --locked -j 1 --manifest-path protocol_rust/Cargo.toml --target-dir ../target --bin spiral-lab`.

| Host and source | Path relative to that host's temporary lab | Release SHA-256 |
|---|---|---|
| OCI `2605059` | `old/target/release/spiral-lab` | `8b88e8b0fd6b4d6fa267c31550bdce2ba0cff3a77a7e8739329cd6ade2e7155a` |
| OCI `0950ecb` | `new/target/release/spiral-lab` | `851846ea255c1c5e95b364387ce56e8eea9555adddd5c1ca6bf701890ec8cc5b` |
| WSL `0950ecb` | `new/target/release/spiral-lab` | `e31cdf73c23d21413b85dec043f200e3df85d469cf3620c0898c5b0826ce1b40` |

| Process | PID | Source | Test identity used or trusted | Exit | Elapsed / limit (s) |
|---|---:|---|---|---:|---:|
| OCI baseline server | 547670 | `2605059` | Old | 0 | 0.054780 / 20 |
| OCI baseline client | 547674 | `0950ecb` | Old | 0 | 0.022210 / 10 |
| OCI failed server | 547680 | `0950ecb` | New, startup only | 1 | 0.016811 / 5 |
| OCI restarted server | 547685 | `2605059` | Old | 0 | 0.436434 / 60 |
| WSL fresh client | 3460 | `0950ecb` | Old | 0 | 0.199794 / 40 |

| Test identity | SHA-256 of raw Ed25519 public key | SHA-256 of TLS public key (DER SubjectPublicKeyInfo) |
|---|---|---|
| Old | `d0388063373f129a9cd26bcc452b946a77392721c7d8afda43c5a59d5cc28103` | `004f32cd23c27fc6d6b8fda5dc24386a33e7cab78c9366d6604d2e748878bfe0` |
| New | `e5af6002a894df861b730c5b9e0bdf9d30c6581535517d9cce4e33ceb6152c3b` | `0333a5d8e1c78014f4214c9a1a169b808ed19a399adb1046879cd81375f16032` |

The [launcher](collector/builds.py#L161-L205) hashed the open ELF before and after
each child and executed that descriptor. It also checked the listening socket owner
and hashed `/proc/<pid>/exe` for both ready servers. Both live hashes matched the
old OCI build. The failed start and clients have descriptor evidence only.

1. WSL stored and acknowledged the old trust files before the OCI baseline.
   The baseline used two OCI processes. They exchanged one echo and closed cleanly.
2. The [worker](collector/rollback.py#L149-L201) set the new disposable `auth.bin`
   to 0644 under a private 0700 directory. The server reported `Error: Input`
   without reporting readiness. Its sole stdout record showed failure, zero executed
   or rejected KEM jobs and zero live keys. The streams match the [earlier fault](../rollback-0950ecb/new.stderr).
   The runner restored mode 0600, checked both identities and verified the failed PID
   was absent before launching the old server. The fault was deliberate. This
   result does not establish a defect in the new executable.
3. WSL connected through SSH local forwarding to the restarted loopback listener.
   The original CA and pin digests matched those used by the client. It authenticated
   the old server and verified the 64-byte echo. Both connections completed authenticated
   CLOSE on both ends. Session, transcript and binding digests matched within each pair
   and changed between pairs. Each successful server released admission and closed
   its signing key. All five children were reaped, all reported zero live KEM keys
   and both hosts reported fixture cleanup.

## Check the submitted evidence offline

From a clean documentation checkout with both Git objects, use Bash, Git, GNU coreutils
and Python 3.12 on Linux. The [reader](replay.py) uses the recorded collector with
the [restore helper](../restore-0950ecb/restore.py) and [staging helper](../rollback-0950ecb/drill.py).
It checks both source snapshots, the archive, the host receipts and 43 negative controls.
The following commands also run the contract tests at each revision. No host connection is needed.

```bash
set -euo pipefail
ev="$PWD/docs/evidence/dual-release-rollback"
lab=$(mktemp -d)
git worktree add --quiet --detach "$lab/old" 2605059a9545741d0f1764966408c30dfa3a1048
trap 'git worktree remove "$lab/old"; rmdir "$lab"' EXIT
git worktree add --quiet --detach "$lab/new" 0950ecb629a9da413b40e06450a16a626f4ead3c
trap 'git worktree remove "$lab/new"; git worktree remove "$lab/old"; rmdir "$lab"' EXIT
(cd "$ev" && sha256sum -c SHA256SUMS && sha256sum -c Spiral-dual-rollback-wsl-oci.tar.gz.sha256)
python3 -I -B "$ev/replay.py" "$lab/old" "$lab/new" | cmp - "$ev/replay.txt"
for source in "$lab/old" "$lab/new"; do
  (cd "$source" && timeout -k 5s 60s python3 -B -m unittest discover \
    -s protocol_rust/validation -p test_cross_host_smoke.py -v)
  test -z "$(git -C "$source" status --porcelain)"
done
```

The [expected output](replay.txt) lists the five launch bindings and live hashes.
The archive contains a receipt, its checksum, both host readback digests in
`readback.json`, the controller exit and the two failed startup streams.
The [collector](collector/evidence.py) checked successful endpoint streams on the hosts.
Only their digests and derived results are public. The ELFs, build logs, credentials
and successful endpoint logs are unavailable for independent reinspection here.
Checksums establish consistency without authenticating the hosts.

This test covers a fresh connection after a failed startup with an unchanged,
approved test identity. It does not cover an upgrade that has already accepted
traffic, state migration, live failover, recovery of service data or production use.
