# WSL verified the previous test identity after an OCI startup failure

**One cross-host cold rollback passed** on [0950ecb629a9da413b40e06450a16a626f4ead3c](https://github.com/1xvn/Spiral-KEM/commit/0950ecb629a9da413b40e06450a16a626f4ead3c).
The OCI server restarted with its previously approved test identity. A fresh
WSL client used the CA and pin it had stored before the attempted switch.
It verified one 64-byte echo and both endpoints completed authenticated CLOSE.

This run combines the public trust handoff from the [cross-host restore](../restore-0950ecb/README.md)
with the [local rollback](../rollback-0950ecb/README.md) startup fault.
All three runs used separate fixtures. Here the two disposable generations
used the same OCI binary. The drill did not restore a backup, change the
software version or recover service data.

## Evidence and order

The [submitted archive](Spiral-rollback-wsl-oci-0950ecb.tar.gz) matches its
[SHA-256 sidecar](Spiral-rollback-wsl-oci-0950ecb.tar.gz.sha256).
The controller recorded 2026-12-17 11:26:47.008939–11:26:49.089522 UTC.
Its [limits](collector/limits.json) allowed one attempt and one worker per
endpoint. The client acknowledged the old CA, chain and pin over SSH before
the OCI baseline. The runner compared the original trust digests with the
approved generation and the files the WSL client used after restart.

| Phase | Host and PID | Exit | Elapsed / limit (s) | Result |
|---|---|---:|---:|---|
| Old server and local client | OCI 526645 / 526649 | 0 / 0 | 0.030436 / 20 and 0.012778 / 10 | One baseline echo, both closes, both children reaped |
| New server | OCI 526655 | 1 | 0.004025 / 5 | Expected rejection before readiness, no client |
| Old server restarted | OCI 526660 | 0 | 0.259085 / 60 | Previous key paths, matching executable, owned loopback listener |
| Fresh client | WSL 2334 | 0 | 0.203142 / 40 | One verified request and response, 64 bytes each way |

The [runner](collector/rollback.py#L168-L249) temporarily changed the new
test signing file to mode 0644 inside a private 0700 directory. Its only
stderr was `Error: Input`. The single stdout record reported failure, zero
executed or rejected KEM jobs and zero live keys. Both streams match the
[earlier rejection](../rollback-0950ecb/new.stdout). The generic error alone
cannot identify the internal branch. The [candidate loads the signing key
before binding](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/src/main.rs#L399-L411).

On the OCI monotonic clock, the failed process was reaped at 3541685.180671156 s.
The runner restored the test file mode, rechecked both generations and confirmed
PID absence at 3541685.182553245 s before starting the old server at
3541685.182564765 s. No timestamp subtraction across hosts is needed.

| Generation | SHA-256 of raw Ed25519 public key | SHA-256 of TLS leaf DER SubjectPublicKeyInfo |
|---|---|---|
| Approved before and after | `685558281ad32d88df0782e8bdd7207627e746dd41818cffaf7f51c2bbbc2c48` | `c07ab7f40c631cfd0eda4adbb091777fb5b30b9c28e23238d5249eb27494462f` |
| New, rejected | `0b052e47c9652d50aaff34b6c4309b0b318d919bc1f605c797a1cbd43cce9782` | `4cef423ec0a43c584611429f2a8b4a3155b5c264aae83785fe6270e2efc6a1c4` |

The [controller](collector/rollback.py#L272-L336) verified the SSH loopback
forward from WSL port 39170 to OCI port 39401. The session ID, transcript
and channel binding digests matched across endpoints and differed from the
baseline. Server authentication follows from the successful [pinned client
path](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/src/main.rs#L281-L304)
and [signature and Finished checks](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/src/handshake.rs#L288-L324).
The [client compares the returned bytes](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/src/main.rs#L357-L374)
after the [server echoes the received data](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/src/main.rs#L488-L490).
These are source prerequisites. The receipt has no individual handshake trace.

The restarted server and client executed 2 and 1 KEM jobs respectively.
Both reported zero rejected jobs and zero live keys. The server released
admission and closed its signing key. All five child PIDs were absent after
reaping. Both hosts reported temporary directory cleanup. The OCI worker
used 0.709262 of 120 s and the WSL controller used 2.080533 of 150 s.
SSH and the outer controller exited 0. The intervals overlap and exclude setup.

## Builds and independent replay

Both Ubuntu 24.04 hosts reported Rust and Cargo 1.99.1, GCC 13.3.0,
Python 3.12.3, cryptography 50.0.2 and OpenSSL CLI 3.0.13. The receipt
includes the [locked release build command](../restore-0950ecb/restore.py#L36)
and normalized child commands. Both builds exited 0 and reported 13
contract tests during setup.

| Host | Recorded ELF SHA-256 before and after | Setup / limit (s) |
|---|---|---:|
| OCI AArch64 | `ba27dc2de38a69b6dd2f369ca58b1d71a551e27f5eaad7fb29311197e6e2a78e` | 136.003643 / 1800 |
| WSL2 x86-64 | `2e93f48b449cfe4f644e64298ee4df2e568f8c6e4e8878560cb0c4d98806984a` | 86.083854 / 1800 |

From a clean documentation checkout with the candidate Git object, use
Bash, Git, GNU coreutils and Python 3.12. This procedure opens no connection.

```bash
set -euo pipefail
ev="$PWD/docs/evidence/cross-host-rollback-0950ecb"
lab=$(mktemp -d)
git worktree add --quiet --detach "$lab/src" 0950ecb629a9da413b40e06450a16a626f4ead3c
trap 'git worktree remove "$lab/src"; rmdir "$lab"' EXIT
(cd "$ev" && sha256sum -c SHA256SUMS && sha256sum -c Spiral-rollback-wsl-oci-0950ecb.tar.gz.sha256)
python3 -I -B "$ev/replay.py" "$lab/src" | cmp - "$ev/replay.txt"
(cd "$lab/src" && timeout -k 5s 60s python3 -B -m unittest discover -s protocol_rust/validation -p test_cross_host_smoke.py -v)
test -z "$(git -C "$lab/src" status --porcelain)"
```

[Replay](replay.py) reconstructs the collector's import layout in a
temporary directory using the unchanged files from the earlier drills.
It checks the clean source snapshot, lock, exact archive and six public
members, including the controller exit and both failed startup streams.
The [collector](collector/evidence.py) computed each readback digest
from the corresponding host record after checking the local originals.
Replay recomputes both digests from the submitted receipt. The [output](replay.txt)
includes 34 rejected changes to copies of this evidence. Replay and the 13
offline contract tests exited 0.

The successful endpoint streams, setup logs, key material and executables
stayed on the hosts. The archive supports consistency checks on reported
observations. It cannot independently authenticate the hosts, rehash their
ELFs or establish production readiness, custody or secure erasure.
