# Spiral-KEM research release decision and external review brief

**Candidate source** `0950ecb629a9da413b40e06450a16a626f4ead3c`, Git tree `0957078ad7cb9aab722ba2c862fa323b9185aa2c`. The published prerelease tag points to that source. [research-0950ecb](https://github.com/1xvn/Spiral-KEM/releases/tag/research-0950ecb) · [Candidate commit](https://github.com/1xvn/Spiral-KEM/commit/0950ecb629a9da413b40e06450a16a626f4ead3c)

**Documentation** The prerelease links to the original review at `ebc023069c1e4148db2d47e78f400fa42e2fb19e`. The evidence table below includes results documented after publication. The linked merge SHAs identify when those records entered the repository. The checkout and build commands use the candidate SHA above. [Original review](https://github.com/1xvn/Spiral-KEM/blob/ebc023069c1e4148db2d47e78f400fa42e2fb19e/docs/RESEARCH_RELEASE_REVIEW.md)

| Use | Decision | Boundary |
|---|---|---|
| Source and results for research review | **Published as a limited research prerelease.** | Public fixtures, temporary identities and isolated labs only. The prerelease records the strict memory failure and the unresolved constant-time and security assessments. |
| Real data protection | **Do not deploy.** | No established security level, candidate constant-time assessment or clean strict memory verdict. For real traffic the operator must independently approve and configure a maintained standard TLS 1.3 service, identity and access controls, and storage protection. Keep this experimental channel outside that trust boundary. |

Each source revision or build needs its own evidence. [Repository terms](../LICENSE)

## What the candidate evidence supports

Unless explicitly marked historical, the rows below refer to the source above. A successful replay of an expected failure preserves the failed diagnostic.

| Area | Observation and record | Scope and gaps |
|---|---|---|
| Functionality | Six push jobs succeeded. The [functional receipt](evidence/release-0950ecb/functional-receipt.json) lists 32 checks including tool and build checks. [OPT2 equivalence](evidence/research-candidate-0950ecb/verify_equivalence.stdout) and [compact wire](evidence/research-candidate-0950ecb/verify_opt2.stdout) each include 24 exchanges. [Exits](evidence/research-candidate-0950ecb/exit-codes.txt) were 0. | The combined CI job explicitly reported `memory_checked=false`. The receipt carries hashes in place of child streams. |
| Input handling | The [three fixture rows](evidence/release-0950ecb/skw1.jsonl) come verbatim from candidate `native.out` identified by the [memory manifest](evidence/memory-0950ecb/summary.json). A fresh run passed 12/12 and reproduced all rows. Profile 6 Python and C matched 512 public-key and 768 ciphertext positions. At `t[1][0]` and `u[1][255]`, both accepted 3328 and rejected 3329. The C ciphertext API also cleared the key, zeroed 32 output bytes and rejected reuse. | Structural acceptance alone says nothing about authentication. The [record receipt](evidence/release-0950ecb/record-receipt.json) binds the engine log and differential report. TLS lifecycle included six authenticated Rust and six independent-peer cases. |
| Cross-host TLS | [WSL2 x86-64 to OCI AArch64](../protocol_rust/SESSION_ISOLATION.md#cross-host-results-for-0950ecb) passed Hold, Release and Timeout. Each healthy lane completed 17, 11 and 202 verified echoes during the respective stall. A replacement succeeded in each case. Server and gate exited 0. Only the Timeout target exited 1 as expected. | Private archive replay exited 0, 46 files matched, both source snapshots matched 188 files. We compared recorded ELF digests. The executables were unavailable. A separate OCI preparation report disagreed on ELF, CA, pin and provenance and was excluded. Same-run OCI compiler and leaf fingerprint remain unknown. |
| Memory and cleanup | **Strict failure.** [Local Linux x86-64 diagnostics](CANDIDATE_MEMORY.ko.md) and [hashes, exits and receipt](evidence/memory-0950ecb/summary.json). Four of six controls reported 48 B possibly lost. The strict reader again exited 1. Release success and Finished rejection reported 4 errors in 2 contexts and 1 in 1, respectively, both Memcheck exit 99. Collector exit 1. | C ASan/UBSan and selected Rust cleanup tests passed within their scopes. These observations cover named buffers. Root cause of the AES-GCM diagnostics remains open. No host-wide erasure claim. |
| Constant time | **Unverified on this candidate.** No matching release branch/address trace or controlled interval timing result. | [Historical trace](../protocol_rust/RELEASE_TRACE.md) belongs to `9d8e8a7`. [Candidate performance](CANDIDATE_PERFORMANCE.ko.md) measures API and session latency. Neither establishes constant time here. |
| Cryptographic rationale | [OPT2 calculation](../results/opt2_dfr_recheck.json) and [separate DGH-RRT vector](../code/dgh_rrt/evidence/quotient_shake256/check.json) reproduced. [Review of assumptions](CRYPTO_EVIDENCE.ko.md) separates per-key correctness, model bounds and measurements. | OPT2 uses SKW1 profile 6 on suite `0xF001`. The independent quotient Python profile uses unbounded sampling and radius 416. The bounded radius-475 argument is a separate experiment. |
| Load and resource return | [Local loopback](CANDIDATE_LOAD.ko.md) and [receipts](evidence/load-0950ecb/receipts.json). Smoke and rotation passed with collector and reader exit 0. One rotation of 64 pairs, 300.001138 s traffic, 312.173025 s external elapsed, 384,000 echoes, 134/134 authenticated closures including setup, final active/pending/live keys 0. | The interrupt control had collector and normal reader exit 1, operator exit 0. Process cleanup was observed. The separate reconnect run below covers recovery of service for one new local connection. Key erasure during the interrupted process and 24-hour service remain unverified. |
| Local reconnect after interruption | After the planned interruption and process cleanup, a fresh loopback probe on Linux x86-64 verified one 16,384-byte echo and closed both sides with authenticated CLOSE. The probe exited 0 with active, pending and live keys all at 0. [Restart log](evidence/reconnect-0950ecb/probe.stdout.jsonl) · [Receipt](evidence/reconnect-0950ecb/receipt.json) | The restarted probe hosted both endpoints in one process and generated a fresh CA, leaf certificate, signing key and pin. Service restart with the original identity, independent endpoint restarts and session resumption remain unverified in this run. The interrupted run still failed its normal readback. [Interrupt archive](evidence/reconnect-0950ecb/interrupt.tar.gz) · [Readback](evidence/reconnect-0950ecb/replay.txt) |
| Recovery in functional CI | Both key suites passed. The [candidate runner](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/ci/validate.py#L170-L181) and [transcript checks](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/ci/evidence.py#L81-L99) require the exact 11 operations and 20 recovery tests and [zero exits](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/ci/validate.py#L87-L89). | The hosted [receipt](evidence/release-0950ecb/functional-receipt.json) supplies report hashes. It omits individual results and the hosted ELF digest. |
| Local recovery after a directory sync error | On the retained release and a clean rebuild, `auth-restore` exited 1 after the file sync succeeded and the parent sync returned injected `EIO`. A file remained visible. The drill kept that generation inactive, restored both approved roles elsewhere, verified a 64-byte echo and authenticated CLOSE, then rejected a revoked pin. Each build passed 11 operations, 20 recovery tests and one drill. [Traces and exits](evidence/recovery-publication-0950ecb/README.md) · [Replay](evidence/recovery-publication-0950ecb/replay.txt) A separate [temporary file sync failure](evidence/isolated-release-0950ecb/README.md#file-sync-before-publication) left the directory empty. A retry restored the approved auth fingerprint. | Linux x86-64, overlayfs, disposable identities under one UID. The operator procedure controls activation. Crash durability, automatic quarantine and separate custody remain unverified. |
| Recovery after a failed TLS key publication | The retained build wrote both backups and an [independent build of the same source](evidence/leaf-and-restore-0950ecb/README.md#recovery-after-a-failed-second-publication) restored them. An injected rename error left only the already restored authentication key in an inactive directory. A fresh directory passed both fingerprint checks, one 64-byte echo and authenticated CLOSE. [Trace and exits](evidence/leaf-and-restore-0950ecb/restore.txt) | One Linux host and one UID. The test operator kept the partial generation inactive. Power-loss durability and operational recovery remain unverified. |
| Interrupted TLS key restore | [Two process interruptions](evidence/restore-interruption-0950ecb/README.md) left a private temporary file in one directory and both final names in the other. Neither restore reported success. A fresh directory passed both fingerprint checks, one 64-byte loopback echo and authenticated CLOSE. | One Linux host. The harness kept both directories inactive. Directory sync completion on the second interruption and power-loss durability remain unknown. |
| Release build reproducibility | [Default builds](evidence/release-elf-0950ecb/README.md) differed. The [shared patch path result](evidence/remapped-release-0950ecb/README.md) reproduced. Two [independent worktrees](evidence/isolated-release-0950ecb/README.md) also produced byte-identical ELFs with their own verified patch copies and one local GCC path map each. Each passed 32 recovery checks. | One Debian x86-64 host and common toolchain and registry cache. Neither procedure reproduced the retained release hash. Keep each result bound to its own executable. |
| Cross-host restored test identity | OCI AArch64 restored the disposable Ed25519 signing seed and TLS private key from encrypted backups to new paths. Both public fingerprints matched. The WSL2 x86-64 client retained its CA and pin from before backup and verified one 64-byte echo through an SSH loopback forward. Both endpoints completed authenticated CLOSE and exited 0 with zero live keys. [Receipt](evidence/restore-0950ecb/Spiral-restored-wsl-oci-0950ecb.json) · [Drill record](evidence/restore-0950ecb/README.md) | Identity continuity applies to this fixture from before backup through the restored connection. The host ELF digests are reported in the receipt. Independent rehashing requires the original executables. Separate custody and production recovery remain unverified. |
| Local staging rollback | On Debian x86-64 the new test generation exited 1 with `Error: Input` before reporting a listener. After reaping it, the runner restarted the previous approved test generation. A fresh client retained the prior CA and pin, verified one 64-byte echo and completed authenticated CLOSE with the server. Both endpoints exited 0 with zero live keys. [Startup rejection](evidence/rollback-0950ecb/new.stdout) · [Receipt](evidence/rollback-0950ecb/receipt.json) | One cold rollback between two disposable key generations with the same release binary. This run used one Debian host. The next row covers the two-host drill. [Drill record](evidence/rollback-0950ecb/README.md) |
| Cross-host staging rollback | On OCI AArch64, the new test identity failed to start (exit 1). The runner confirmed the failed PID was gone before restarting the previous approved identity. WSL2 Ubuntu 24.04 x86-64 retained its CA and pin, verified one 64-byte echo and completed authenticated CLOSE on both endpoints. Both exited 0 with zero live keys. [Drill and limits](evidence/cross-host-rollback-0950ecb/README.md) · [Replay](evidence/cross-host-rollback-0950ecb/replay.txt) | One cold restart using the same OCI release binary. The archive includes the failed startup streams and both host readback digests. Successful endpoint logs and ELFs stayed on the hosts. |
| Cross-host rollback between releases | OCI ran historical `2605059` before and after a planned startup rejection of `0950ecb` (exit 1). Both live server ELF hashes matched the earlier build. A fresh `0950ecb` WSL client retained its CA and pin, authenticated the restarted server, verified one 64-byte echo and completed authenticated CLOSE. Both endpoints exited 0 with zero live keys. [Builds and timeline](evidence/dual-release-rollback/README.md) · [Replay](evidence/dual-release-rollback/replay.txt) | One cold restart with disposable identities. The baseline client ran on OCI. The new server never reported readiness. This drill stopped at startup rejection before returning to the earlier server. |
| Cross-host rollback after traffic | In a separate trial, WSL verified one 64-byte echo and authenticated CLOSE on OCI `0950ecb`. After the new server exited and its listener was gone, a fresh WSL client used the previously cached CA and pin for historical `2605059` and verified the same exchange. All four processes exited 0 with zero live KEM keys. [Builds and sequence](evidence/post-traffic-rollback/README.md) · [Receipt](evidence/post-traffic-rollback/submitted/receipt.json) · [Replay](evidence/post-traffic-rollback/replay.txt) | One planned cold transition with disposable test identities. The recorded ELF hashes match the preceding drill. Service continuity, data recovery and production use remain unverified. |

### Evidence commits added after publication

| Record | Merge adding the evidence | Pinned evidence |
|---|---|---|
| Local post-interruption reconnect | [PR #71](https://github.com/1xvn/Spiral-KEM/pull/71) · [`937657fb8e3a8fc347393184010dd79350336b49`](https://github.com/1xvn/Spiral-KEM/commit/937657fb8e3a8fc347393184010dd79350336b49) | [Interrupt and restart report](https://github.com/1xvn/Spiral-KEM/blob/937657fb8e3a8fc347393184010dd79350336b49/docs/CANDIDATE_LOAD.ko.md#L129-L155) |
| OCI key restore and WSL verification | [PR #72](https://github.com/1xvn/Spiral-KEM/pull/72) · [`9b2c47a03f99911405d7f09969b30fe5cb2b9314`](https://github.com/1xvn/Spiral-KEM/commit/9b2c47a03f99911405d7f09969b30fe5cb2b9314) | [Cross-host drill and receipt](https://github.com/1xvn/Spiral-KEM/blob/9b2c47a03f99911405d7f09969b30fe5cb2b9314/docs/evidence/restore-0950ecb/README.md) |
| Local rollback after failed startup | [PR #73](https://github.com/1xvn/Spiral-KEM/pull/73) · [`2e11bd20ef668931b302e367edd877174dc72956`](https://github.com/1xvn/Spiral-KEM/commit/2e11bd20ef668931b302e367edd877174dc72956) | [Rollback drill and receipt](https://github.com/1xvn/Spiral-KEM/blob/2e11bd20ef668931b302e367edd877174dc72956/docs/evidence/rollback-0950ecb/README.md) |
| AES-256-GCM receive warning review | [PR #74](https://github.com/1xvn/Spiral-KEM/pull/74) · [`3b5e3260cec0c4c3d9d8c83f9e7644893dc20031`](https://github.com/1xvn/Spiral-KEM/commit/3b5e3260cec0c4c3d9d8c83f9e7644893dc20031) | [Archived comparison](https://github.com/1xvn/Spiral-KEM/blob/3b5e3260cec0c4c3d9d8c83f9e7644893dc20031/docs/CANDIDATE_MEMORY.ko.md#L81-L114) |
| Cross-host rollback after traffic | [PR #79](https://github.com/1xvn/Spiral-KEM/pull/79) · [`81c30a34e3c1d98bd980039888cda5118a9a1cc6`](https://github.com/1xvn/Spiral-KEM/commit/81c30a34e3c1d98bd980039888cda5118a9a1cc6) | [OCI and WSL receipt](https://github.com/1xvn/Spiral-KEM/blob/81c30a34e3c1d98bd980039888cda5118a9a1cc6/docs/evidence/post-traffic-rollback/submitted/receipt.json) |

The receive warning review located the reported branch at the TLS authentication tag comparison in the archived Spiral and TLS-only builds. A [separate TLS leaf comparison](evidence/leaf-and-restore-0950ecb/README.md#tls-leaf-comparison) reproduced the same Spiral header-read warning with an RSA-2048 TLS leaf. Memcheck attributed the stack allocation to `mgf1` instead of `eddsa_digest`. The root cause remains unresolved. All six original candidate reruns and the three new diagnostics have Memcheck exit 99 and collector exit 1. [Comparison results](evidence/memory-0950ecb/versions/summary.json) · [Offline check output](evidence/memory-0950ecb/receive/verified.txt)

**Historical context only.** [Earlier release notes](RELEASE_NOTES.ko.md) and [deployment assessment](DEPLOYMENT_DECISION.ko.md) concern `2605059`. Their platform recovery and staging references, older long runs and the separate instrumented record run at `40443a2` do not fill candidate gaps.

## Candidate CI records

We checked the run, job, source and artifact identities against GitHub and hashed the seven original ZIPs. [SHA-256 list](evidence/release-0950ecb/actions.sha256) uses the artifact names with a `.zip` suffix. With all downloads named accordingly, run `sha256sum -c /path/to/actions.sha256` in the download directory. GitHub may require sign-in and expires artifacts. The two receipt files above are unchanged ZIP members. A digest verifies bytes, not authorship.

| Workflow and command source | Job | Original archive | Checked scope |
|---|---|---|---|
| [Functional](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/.github/workflows/validation.yml) | [49181044146](https://github.com/1xvn/Spiral-KEM/actions/runs/49181044146/job/151293765088) | [16704246598](https://github.com/1xvn/Spiral-KEM/actions/runs/49181044146/artifacts/16704246598) | 32 check entries |
| [Python](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/.github/workflows/coverage-fuzz.yml) | [49181044209](https://github.com/1xvn/Spiral-KEM/actions/runs/49181044209/job/151293765043) | [16704396612](https://github.com/1xvn/Spiral-KEM/actions/runs/49181044209/artifacts/16704396612) | 5 targets, 223 files saved, final replay count unknown |
| [C ciphertext](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/.github/workflows/native-ct-fuzz.yml) | [49181044188](https://github.com/1xvn/Spiral-KEM/actions/runs/49181044188/job/151293765013) | [16704480409](https://github.com/1xvn/Spiral-KEM/actions/runs/49181044188/artifacts/16704480409) | 52/52 files replayed |
| [Rust parsers](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/.github/workflows/rust-parser-fuzz.yml) | [49181044163](https://github.com/1xvn/Spiral-KEM/actions/runs/49181044163/job/151293764998) | [16704465465](https://github.com/1xvn/Spiral-KEM/actions/runs/49181044163/artifacts/16704465465) | Frame 76/76, hello 68/68 replayed |
| [Rust records](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/.github/workflows/rust-record-fuzz.yml) | [49181044277](https://github.com/1xvn/Spiral-KEM/actions/runs/49181044277/job/151293765354) | [16704371559](https://github.com/1xvn/Spiral-KEM/actions/runs/49181044277/artifacts/16704371559) · [16704092713](https://github.com/1xvn/Spiral-KEM/actions/runs/49181044277/artifacts/16704092713) | 578 initialization callbacks within 2,000, 641/641 files replayed, 2,987 replay commands |
| [TLS lifecycle](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/.github/workflows/channel-lifecycle.yml) | [49181044200](https://github.com/1xvn/Spiral-KEM/actions/runs/49181044200/job/151293765166) | [16703753569](https://github.com/1xvn/Spiral-KEM/actions/runs/49181044200/artifacts/16703753569) | 8 loop methods, 27 subcases, TLS cases counted separately |

The nine fuzz targets each requested and executed 2,000 units with engine exit 0. C and Rust differential replay matched 837/837 saved inputs. Counts come from the engine logs, corpus manifests and replay batches. Ordinary CI did not measure total mutation attempts or live record commands. A saved record command named `mutate` is one replay instruction. The functional job ran `.ci-venv/bin/python ci/validate.py --cargo cargo --output ci-results/functional`.

## How to reproduce the public subset

Use a clean documentation checkout with the candidate Git object. The tag alone predates this guide. The [release ZIP and checksum](https://github.com/1xvn/Spiral-KEM/releases/tag/research-0950ecb) cover nine selected records. In a separate download directory, run `sha256sum -c Spiral-KEM-research-0950ecb-evidence.zip.sha256`, extract the ZIP into an empty directory and run `sha256sum -c SHA256SUMS` there. Return to the documentation checkout for the full replay below.

Tested on Debian 13 x86-64 with Bash, Git, Python 3.12.14 with venv and pip, GCC 14.2, make and OpenSSL 3.5.7 development headers. The native tests import `cryptography` via `protocol_v01.handshake`. The block installs the [candidate's pinned dependencies](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_v01/requirements.txt) in a temporary environment. Allow package downloads or supply a local wheelhouse. It creates a disposable worktree, retains logs in the printed temporary directory and checks the [fixture outputs](evidence/research-candidate-0950ecb/SHA256SUMS), [release files](evidence/release-0950ecb/SHA256SUMS), [load archives](evidence/load-0950ecb/SHA256SUMS) and [performance records](evidence/performance-0950ecb/SHA256SUMS). It replays saved load and performance data offline. It does not rerun CI, the hosts or Memcheck.

```bash
set -euo pipefail
pin=0950ecb629a9da413b40e06450a16a626f4ead3c
ev="$PWD/docs/evidence"
lab=$(mktemp -d)
echo "$lab"
git worktree add --quiet --detach "$lab/src" "$pin"
test "$(git -C "$lab/src" rev-parse HEAD)" = "$pin"
test -z "$(git -C "$lab/src" status --porcelain)"
for suite in research-candidate release load performance; do
  (cd "$ev/$suite-0950ecb" && sha256sum -c SHA256SUMS)
done
(
  cd "$lab/src"
  export PYTHONDONTWRITEBYTECODE=1
  for test in verify_equivalence verify_opt2; do
    python3 -B "code/opt2/$test.py" > "$lab/$test.stdout"
    cmp "$lab/$test.stdout" "$ev/research-candidate-0950ecb/$test.stdout"
  done
  python3 -B code/dgh_rrt/check_quotient_shake256.py --emit "$lab/vector" > "$lab/dgh.json"
  cmp "$lab/dgh.json" code/dgh_rrt/evidence/quotient_shake256/check.json
  cmp "$lab/vector/ciphertext.bin" code/dgh_rrt/evidence/quotient_shake256/ciphertext.bin
  python3 -m venv "$lab/venv"
  export PATH="$lab/venv/bin:$PATH"
  python3 -m pip install -r protocol_v01/requirements.txt
  python3 -m pip check
  make -C native_research check PYTHON=python3 > "$lab/native.out" 2> "$lab/native.err"
  grep '^{"fixture":' "$lab/native.out" > "$lab/skw1.jsonl"
  cmp "$lab/skw1.jsonl" "$ev/release-0950ecb/skw1.jsonl"
  grep -E '^Ran 12 tests ' "$lab/native.err"
  grep -Fx 'OK' "$lab/native.err"
)
PYTHONPATH="$lab/src/protocol_rust/validation" python3 -B "$ev/load-0950ecb/replay.py" > "$lab/load.txt"
cmp "$lab/load.txt" "$ev/load-0950ecb/replay.txt"
python3 -B research/performance_0950ecb/summarize.py "$ev/performance-0950ecb" > "$lab/perf.json"
cmp "$lab/perf.json" "$ev/performance-0950ecb/summary.json"
test -z "$(git -C "$lab/src" status --porcelain)"
git worktree remove "$lab/src"
```

The [extended cryptographic checks](CRYPTO_EVIDENCE.ko.md#5-재현-범위) also exited 0 with eight unit tests and exact matches for eleven JSON files, one ciphertext and one radius table. The 2,995 old seed observations are a replay of a historical sample with unrecorded collection HEAD.

**Binary attribution.** We rehashed the eight local files in the memory manifest, including release `spiral-lab` (`9f7cad836a5010cd4f20a3b776db194821de526672d9874d04050b07381998d8`), the load probe (`452ab44752320a1fe26d3f0478a0506920fe6b2fa4229b0caa94bf4e675b1057`) and [four benchmark binaries](evidence/performance-0950ecb/binaries-before.txt). The benchmark and diagnostic builds are distinct. The underlying diagnostic logs and cross-host archive remain private. Their linked summaries give recorded digests and commands for reviewers with authorized access.

### Replay the follow-up evidence

From the root of a clean documentation checkout, use Bash, Git and Python 3.12.
This block checks the committed checksums and reproduces the saved offline outputs
for the restart, restore, directory sync failure and four rollback drills.
The two-build replay checks both
source revisions and lock files. The reconnect replay uses the candidate reader.
Successful rollback endpoint streams and cross-host ELF files require separate access.

```bash
set -euo pipefail
ev="$PWD/docs/evidence"
pin=0950ecb629a9da413b40e06450a16a626f4ead3c
lab=$(mktemp -d)
git worktree add --quiet --detach "$lab/src" "$pin"
trap 'git worktree remove "$lab/src"; rmdir "$lab"' EXIT
git worktree add --quiet --detach "$lab/old" 2605059a9545741d0f1764966408c30dfa3a1048
trap 'git worktree remove "$lab/old"; git worktree remove "$lab/src"; rmdir "$lab"' EXIT
(cd "$ev/dual-release-rollback" && sha256sum -c SHA256SUMS)
(cd "$ev/post-traffic-rollback" && sha256sum -c SHA256SUMS && cd submitted && sha256sum -c SHA256SUMS)
for suite in reconnect restore recovery-publication rollback cross-host-rollback; do
  (cd "$ev/$suite-0950ecb" && sha256sum -c SHA256SUMS)
done
(
  cd "$ev/restore-0950ecb"
  sha256sum -c Spiral-restored-wsl-oci-0950ecb.json.sha256
)
PYTHONPATH="$lab/src/protocol_rust/validation" \
  python3 -B "$ev/reconnect-0950ecb/replay.py" | cmp - "$ev/reconnect-0950ecb/replay.txt"
python3 -I -B "$ev/restore-0950ecb/replay.py" "$lab/src" | cmp - "$ev/restore-0950ecb/replay.txt"
python3 -I -B "$ev/recovery-publication-0950ecb/replay.py" "$lab/src" | cmp - "$ev/recovery-publication-0950ecb/replay.txt"
python3 -I -B "$ev/rollback-0950ecb/replay.py" | cmp - "$ev/rollback-0950ecb/replay.txt"
python3 -I -B "$ev/cross-host-rollback-0950ecb/replay.py" "$lab/src" | cmp - "$ev/cross-host-rollback-0950ecb/replay.txt"
python3 -I -B "$ev/dual-release-rollback/replay.py" "$lab/old" "$lab/src" | cmp - "$ev/dual-release-rollback/replay.txt"
python3 -I -B "$ev/post-traffic-rollback/replay.py" | cmp - "$ev/post-traffic-rollback/replay.txt"
test -z "$(git -C "$lab/old" status --porcelain)"
test -z "$(git -C "$lab/src" status --porcelain)"
```

### Compare the recovery builds and diagnostic series offline

Use the documentation checkout containing [the comparison reader](evidence/linked-replay-0950ecb/linked.py).
The original tag and preview ZIP predate these observations. The following block
uses Bash, GNU coreutils and Python 3.12 with site packages disabled. It reads
published records only. It requires no keys, network, builds or new TLS sessions.

```bash
set -euo pipefail
ev="$PWD/docs/evidence"
for suite in memory-0950ecb/receive isolated-release-0950ecb leaf-and-restore-0950ecb \
  restore-interruption-0950ecb matched-tls-0950ecb tls-record-lengths-0950ecb \
  tls-receive-records-0950ecb tls-shutdown-polls-0950ecb; do
  (cd "$ev/$suite" && sha256sum --strict -c SHA256SUMS)
done
python3 -I -S -B "$ev/leaf-and-restore-0950ecb/replay.py" | cmp - <(head -n 3 "$ev/leaf-and-restore-0950ecb/readback.txt")
python3 -I -S -B "$ev/restore-interruption-0950ecb/readback.py"
python3 -I -S -B "$ev/linked-replay-0950ecb/linked.py"
python3 -I -S -B "$ev/linked-replay-0950ecb/test_linked.py" -v
```

The [backup writer](evidence/leaf-and-restore-0950ecb/restore.txt) and the
[interruption drill](evidence/restore-interruption-0950ecb/observation.json)
identify the retained release (`9f7cad83…`). The restorer and live server
in the backup trial match both [final independent builds](evidence/isolated-release-0950ecb/builds.txt)
(`312b0bb3…`). These checks compare recorded digests. They cannot rehash
unpublished executables or establish durability after a power loss.

The four series below used two instrumented executables. Each series ran
TLS only, Spiral, Spiral and TLS only in that order. The readers check the
four individual reports before comparing identities across them. The 16 log
digests are distinct. Each series used a different leaf certificate digest.

| Series | Diagnostic ELF prefix | TLS acceptance | Application decrypt | writev |
|---|---|---:|---:|---:|
| [Matched reads](evidence/matched-tls-0950ecb/README.md) | `a0053585` | 1 | 2 | 4 |
| [Client record lengths](evidence/tls-record-lengths-0950ecb/README.md) | `a0053585` | 0 | 2 | 4 |
| [Server read polls](evidence/tls-receive-records-0950ecb/README.md) | `2c6d9464` | 0 | 2 | 4 |
| [Deferred shutdown](evidence/tls-shutdown-polls-0950ecb/README.md) | `2c6d9464` | 1 | 2 | 4 |

Counts are printed Memcheck contexts. All eight Spiral sessions printed an
application decrypt context. None of the eight TLS-only sessions did. In the
last series the server processed encrypted lengths 74 and 19 on separate
reads, and both application warnings preceded client shutdown. This rules
out a shared poll as a prerequisite for those observations. Scheduling,
credentials and instrumentation varied. These counts do not measure an
incidence rate or identify a cause. **Strict diagnostics failed** with 16
Memcheck exits of 99. A successful replay preserves that verdict. The
diagnostic builds do not establish behavior of the uninstrumented release.

## Requests for independent reviewers

| Reviewer | Evidence needed before widening the claim |
|---|---|
| Cryptographer | Check the OPT2 per-key sufficient condition `W ≤ 830` and bound the remaining seed population under the fixed sampler. Separately evaluate the mixed-error 42-row assumption, resource losses and ideal-to-fixed SHAKE256 step. The experimental requirement `a₄₂ ≤ 2⁻³³⁴` is unproved. |
| Implementation and toolchain reviewers | Reconcile the four control warnings and TLS diagnostics with same-build controls and unsuppressed logs. Assess branch, address and timing behavior separately for each target CPU and exact release ELF under matched public inputs and outcomes. Identify unobserved copies. |
| Platform and recovery owners | Bind host binaries to build manifests and certificate fingerprints from one run. Repeat the documented recovery checks on the intended service hosts and filesystem with approved test identities. Measure sustained service and verify custody and activation controls separately. Record exit codes and resource return. |
| Service owner and security approver | Review access policy, credential custody and rotation, monitoring, restoration objectives and the standard TLS data path. Require independent design and implementation sign-off before giving the experimental KEM any protection role. |

Please return the source and binary identities, method, observed results, limitations and reviewer decision. Share only sanitized evidence. Deployment requires a separate decision by the service owner and security approver.
