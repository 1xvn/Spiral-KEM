# Spiral-KEM research release decision and external review brief

**Source under review** · [0950ecb629a9da413b40e06450a16a626f4ead3c](https://github.com/1xvn/Spiral-KEM/commit/0950ecb629a9da413b40e06450a16a626f4ead3c) · Git tree `0957078ad7cb9aab722ba2c862fa323b9185aa2c`. The evidence index includes later documentation. A checkout of the candidate alone predates that index.

| Use | Decision | Boundary |
|---|---|---|
| Source and results for research review | **Recommend limited publication, subject to maintainer approval.** | Public fixtures, temporary identities and isolated labs only. Publish the strict memory failure and the open questions below with the source. These results support reproducibility and functional study. |
| Real data protection | **Do not deploy.** | No established security level, candidate constant-time assessment or clean strict memory verdict. For real traffic the operator must independently approve and configure a maintained standard TLS 1.3 service, identity and access controls, and storage protection. Keep this experimental channel outside that trust boundary. |

No release tag, binary distribution or production change is authorized by this assessment. A new source revision or build requires its own evidence. The [repository terms](../LICENSE) apply.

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
| Load and resource return | [Local loopback](CANDIDATE_LOAD.ko.md) and [receipts](evidence/load-0950ecb/receipts.json). Smoke and rotation passed with collector and reader exit 0. One rotation of 64 pairs, 300.001138 s traffic, 312.173025 s external elapsed, 384,000 echoes, 134/134 authenticated closures including setup, final active/pending/live keys 0. | The interrupt control had collector and normal reader exit 1, operator exit 0. Process cleanup observed. No post-interrupt reconnect, key erasure or 24-hour pass established. |
| Recovery | The functional job logged `rust-key-operations PASS` and `rust-key-recovery PASS`. The [pinned runner](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/ci/validate.py#L170-L181) requires at least 11 and 20 cases, respectively. The [exit check](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/ci/evidence.py#L43-L45) requires zero. | The receipt supplies report hashes. Individual recovery results and the hosted ELF digest were unavailable in that receipt. See the separate host drill below. |
| Restored test identity | [OCI restore and WSL verification](evidence/restore-0950ecb/README.md) on the candidate. Both public fingerprints matched after encrypted backup and restore to new paths. WSL retained its pre-backup CA and pin, verified one 64-byte echo and completed authenticated CLOSE with OCI. Both endpoints exited 0 with zero live keys. | One disposable identity on a loopback SSH forward. Host binary digests come from the receipt. Independent custody and production recovery remain unverified. |
| Local staging rollback | [One cold rollback](evidence/rollback-0950ecb/README.md) on Debian x86-64. The new generation failed its authentication file mode check before listen. After reaping it, the runner restarted the approved previous generation. A fresh client retained its CA and pin, verified a 64-byte echo and completed authenticated CLOSE on both ends. | Two temporary identities with one release binary. Target-host rollback, changing software versions and recovery of service data remain open. |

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

Start in a clean checkout containing this document and the candidate Git object. Tested on Debian 13 x86-64 with Bash, Python 3.12.14, GCC 14.2, make and OpenSSL 3.5.7 development headers. The block exited 0. It creates a disposable worktree, retains logs in the printed temporary directory and checks the [fixture outputs](evidence/research-candidate-0950ecb/SHA256SUMS), [release files](evidence/release-0950ecb/SHA256SUMS), [load archives](evidence/load-0950ecb/SHA256SUMS) and [performance records](evidence/performance-0950ecb/SHA256SUMS). It replays saved load and performance data offline. It does not rerun CI, the hosts or Memcheck.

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

## Requests for independent reviewers

| Reviewer | Evidence needed before widening the claim |
|---|---|
| Cryptographer | Check the OPT2 per-key sufficient condition `W ≤ 830` and bound the remaining seed population under the fixed sampler. Separately evaluate the mixed-error 42-row assumption, resource losses and ideal-to-fixed SHAKE256 step. The experimental requirement `a₄₂ ≤ 2⁻³³⁴` is unproved. |
| Implementation and toolchain reviewers | Reconcile the four control warnings and TLS diagnostics with same-build controls and unsuppressed logs. Assess branch, address and timing behavior separately for each target CPU and exact release ELF under matched public inputs and outcomes. Identify unobserved copies. |
| Platform and recovery owners | Bind host binaries to build manifests and certificate fingerprints from one run. Demonstrate bounded sustained service, restart after interruption, approved key and pin recovery and rollback on the target filesystem. Record exit codes and resource return. |
| Service owner and security approver | Review access policy, credential custody and rotation, monitoring, restoration objectives and the standard TLS data path. Require independent design and implementation sign-off before giving the experimental KEM any protection role. |

Please return the source and binary identities, method, observed results, limitations and reviewer decision. Share only sanitized evidence. The maintainer decides whether to publish a research tag separately from any deployment approval.
