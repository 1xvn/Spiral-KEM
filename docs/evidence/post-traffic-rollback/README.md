# OCI rolled back after serving WSL traffic on the new build

**One planned cold rollback passed.** OCI served one 64-byte echo on
[0950ecb](https://github.com/1xvn/Spiral-KEM/commit/0950ecb629a9da413b40e06450a16a626f4ead3c)
and exited normally. A fresh WSL client then verified the same exchange on
[2605059](https://github.com/1xvn/Spiral-KEM/commit/2605059a9545741d0f1764966408c30dfa3a1048)
using the earlier generation's CA and pin, cached before the first connection.
Both clients ran `0950ecb`. The [preceding drill](../dual-release-rollback/README.md)
recorded a startup rejection on `0950ecb`. These are separate trials with different test identities.

## Sequence and budgets

[Receipt](submitted/receipt.json) `7958df6d4856e4a9ee66e6062e981a51` records
2026-12-20 07:34:19–07:34:21 UTC. The WSL2 Ubuntu 24.04 x86-64 controller
measured 2.760616 s of 150 s, including the OCI Ubuntu 24.04 AArch64 worker
(1.115919 s of 120 s). Host durations overlap. The controller's monotonic timer
started before its UTC stamp. Both the [controller](submitted/controller.exit)
and SSH worker exited 0. The plan allowed one transition, one worker per endpoint,
one connection per build and one 64-byte request and response per connection.

| Phase | OCI PID | Server s / limit | WSL PID | Client s / limit | Exit server / client | Authenticated CLOSE | Live KEM keys |
|---|---:|---:|---:|---:|---|---|---|
| New | 557405 | 0.262560 / 60 | 1993 | 0.191431 / 40 | 0 / 0 | Both | 0 / 0 |
| Earlier | 557410 | 0.258789 / 60 | 1998 | 0.188768 / 40 | 0 / 0 | Both | 0 / 0 |

1. OCI generated two temporary identities. WSL cached both trust bundles and
   acknowledged their fingerprints before OCI started the new server. The approved,
   cached and used digests match for each generation, including the CA, pin and leaf.
2. Each server listened on OCI loopback port 39401. WSL used SSH local forwarding.
   [CA and pin loading](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/src/main.rs#L273-L301)
   and [server signature verification](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/src/handshake.rs#L288-L299)
   precede the [byte comparison and CLOSE](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/src/main.rs#L347-L374).
   The session, transcript and binding digests match between endpoints and change across connections.
3. Each server exited normally after its one configured connection. On the OCI monotonic clock
   the new server was reaped at 3786936.634094352 s. The runner recorded PID and
   listener absence by 3786936.639385138 s and started the earlier launch at
   3786936.676270317 s. These checkpoints establish order without measuring service downtime.
4. The [new](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/src/main.rs#L488-L513)
   and [earlier](https://github.com/1xvn/Spiral-KEM/blob/2605059a9545741d0f1764966408c30dfa3a1048/protocol_rust/src/main.rs#L504-L529)
   servers check active and pending counts before reporting admission release.
   Both reported closed signing keys. Each pair executed two server KEM jobs and
   one client job with zero rejected jobs. All four PIDs were absent after reaping.
   Both hosts reported cleanup of their temporary fixture directories.

## Build and identity checks

The [launch helper](../dual-release-rollback/collector/builds.py#L161-L205)
checks the open executable before and after each child. Both ready servers
also have a matching live `/proc/<pid>/exe` digest and listener ownership.
Client evidence covers descriptor execution. All three ELF hashes match the preceding drill.

| Host and path relative to its lab | SHA-256 |
|---|---|
| OCI `new/target/release/spiral-lab` | `851846ea255c1c5e95b364387ce56e8eea9555adddd5c1ca6bf701890ec8cc5b` |
| OCI `old/target/release/spiral-lab` | `8b88e8b0fd6b4d6fa267c31550bdce2ba0cff3a77a7e8739329cd6ade2e7155a` |
| WSL `new/target/release/spiral-lab` | `e31cdf73c23d21413b85dec043f200e3df85d469cf3620c0898c5b0826ce1b40` |

| Identity | Raw Ed25519 public key SHA-256 | TLS SubjectPublicKeyInfo DER SHA-256 |
|---|---|---|
| New | `77428490e9c0e76fd69806de6bd08c0af766240555c525bde71224ad18164189` | `73bc5d728cfa483a26cc128e53dccac56388e07ad746bcd11a24fad243003b19` |
| Earlier | `6ea162e01e4eccfefec9b865eea6c68b1dcd3b65740c0f222709b8007acba4a9` | `7dc13b645c1f4f4a1ec948fda94d3478d541961b38dbe6e1eef38c5d5719cafe` |

## Offline verification

The original archive SHA-256 was `e6ef0575740afe70dd940fff225e5d517515a90813093aee048556b8202e1668`.
The three submitted files retain their original bytes and [manifest](submitted/SHA256SUMS).
The transport archive, host-specific launcher and private logs are excluded.
The launcher's embedded Python matched the digest recorded on both hosts.
The [offline reader](replay.py) compares both host inventories to the previous
archive and recomputes the endpoint record hashes. The [expected output](replay.txt)
includes 20 negative controls. From the repository root with Bash and Python 3.12, run

```bash
set -euo pipefail
cd docs/evidence/post-traffic-rollback
sha256sum -c SHA256SUMS
(cd submitted && sha256sum -c SHA256SUMS)
python3 -I -B replay.py | cmp - replay.txt
```

The [combined replay](../../RESEARCH_RELEASE_REVIEW.md#replay-the-follow-up-evidence)
also checks the two source snapshots and Cargo locks. The hosts re-read endpoint
stdout and stderr during collection. Offline verification uses the recorded hashes
and derived fields. It cannot independently rehash the private streams or ELFs,
authenticate the hosts or demonstrate uninterrupted availability, data migration,
production recovery or operation under sustained traffic.
