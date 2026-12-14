# Four-session isolation on a shared server

Run one WSL client controller against one OCI server per scenario. All four peers finish the real TLS and Spiral handshakes before the gate pauses. One session goes through the existing gated TCP relay. Three go directly to the same loopback test listener through a second SSH forward. All share the server process, listener, admission object, signing identity and one KEM worker pool. The worker count is one. The fifth *lifetime* accept opens after the target is reclaimed. At most four sessions are active. The ordinary protocol deadlines, per-IP cap, token bucket, queue capacities and key limits apply.

| Scenario | Terminal condition |
| --- | --- |
| Hold | Keep both relay reads held for at least five seconds after the actual stall witness. Verify continued sibling traffic and release for orderly cleanup. |
| Release | Resume after an acknowledgment barrier and a further round of socket observations. Verify all 1,021 bulk records, the three baseline records and authenticated CLOSE. |
| Timeout | Hold reads through the server's own idle deadline (about 60 seconds). Require the server's timeout record, local failure cleanup and the expected stalled-client failure. Keep healthy peers exchanging through recovery. |

Each healthy challenge is 1,024 public bytes binding its lane, sequence, session ID, exporter binding and transcript. The sender checks the entire echo. The server checks every challenge before echoing. Zero progress, missing events, identity reuse, sequence gaps, unexpected failure and watchdog termination fail the verdict. Raw stderr retains the expected timeout error.

The stall witness requires a new underlying socket write Pending and unchanged written bytes on an open session for at least 200 ms. The controller waits for all three healthy acknowledgments in each round before issuing the next. A further round samples the stalled socket after the previous acknowledgments, while the gate is still held. All three must advance within a five-second observed gap throughout the case. After cleanup the server records admission (3 active, 0 pending) and zero live native keys. Native KEM keys are ephemeral handshake objects. A replacement must complete a fresh handshake, take slot four and exchange a verified echo before the original healthy peers close. The final worker shutdown must report ten executed server jobs, zero rejections and zero live keys.

Budget: 120 seconds per case after SSH setup, with a 115-second remote watchdog and five seconds of kill grace. A watchdog exit fails. The local three-case run took about 70 seconds of case time. Build and SSH setup add time. Local event order and controller monotonic gaps establish functional progress. These observations do not calibrate WSL clocks or measure service capacity.

## Cross-host results for 0950ecb

On 2026-12-14, a WSL2 x86-64 controller and an OCI AArch64 server completed one run of each case at [0950ecb629a9da413b40e06450a16a626f4ead3c](https://github.com/1xvn/Spiral-KEM/commit/0950ecb629a9da413b40e06450a16a626f4ead3c). The [offline verifier](validation/verify_isolation.py) replayed all three cases with exit code 0. All 46 files matched the SHA-256 inventory. Both endpoints reported clean source trees matching the 188 selected files in the pinned checkout.

| Case | Echoes per healthy lane during stall / total | Largest healthy gap | Target outcome | Replacement |
| --- | ---: | ---: | --- | --- |
| Hold | 17 / 28 | 633.580 ms | 5.136 s to the overlap fence, then 1,021 bulk records and authenticated CLOSE | 1 verified echo |
| Release | 11 / 21 | 516.041 ms | 1,021 bulk records and authenticated CLOSE | 1 verified echo |
| Timeout | 202 / 207 | 560.431 ms | Server Deadline at 59.789 s on its own timer, target client exit 1 | 1 verified echo |

For each of lanes 1–3, the stall count includes a sequence only if the controller logged the request, the server echo and the client's verification after stall confirmation and before gate resume or the server timeout event. All three lanes had equal counts in each case. Gaps use the WSL controller's monotonic clock.

In each case, the server reported 3 active sessions, 0 pending and 0 live native keys before the replacement took slot four. All four healthy and replacement sessions closed with authentication. The server released admission, closed its signing identity and drained 10 jobs with zero rejections and zero live keys. The gate reaped the server and observed no remaining listener. The server, gate and clients exited 0 except for the expected Timeout target. Its deadline and cleanup events satisfied the [replay contract](validation/isolation_contract.py).

### Evidence and limits

| Item | SHA-256 |
| --- | --- |
| Private run archive | `06d708566603c6375f414ad9767b5e533ba017a9a91b3c0aa9dc31045dff23ea` |
| Selected source files | `477e7ee0662fdda359a2927431e75b50fd52651ec7e490c8a809ab4ff3b9a920` |
| WSL client ELF, reported before and after | `468745830ddeadabc662c27ebf3d3368c61c7eec546c3e0651dc721384172c21` |
| OCI server ELF, reported at preparation and after each case | `471129e4f811889ca0abc0224943e294870fbe8109984223f8b8b8c158c35272` |
| Archived server preparation file, public/provenance.json | `57c38dd9d019621f681421b0199dce127e38f5eb08e89597567d711047e5aa5f` |

The operator's OCI backup listing matched both the archived preparation file digest and the server ELF digest it records. A separate OCI report described a later preparation with different binary, CA, pin and provenance hashes. We excluded that report. The WSL build reported Rust/Cargo 1.99.1 and GCC 13.3.0. The exact OCI compiler versions and leaf certificate fingerprint for this run remain unverified. The archive contains the public test CA and an unrevoked pin for `spiral-lab.example` and `spiral-research`. We compared recorded digests without access to the original executables.

The raw archive and host reports remain private. Reviewers with the archive can check its digest above and replay it from the pinned checkout. For this result, also check `scope=run`, `requested=all`, both source revisions and the endpoint digests. The verifier also accepts local runs. The commands below the historical results allow a fresh run with new test identities.

```bash
sha256sum "$archive"
python3 -B protocol_rust/validation/verify_isolation.py "$archive"
```

## Historical local results

At clean source `e09e63111f91182a52efe26df48a15507dfcb655`, one Linux x86-64 host ran both endpoints without SSH. Each row has one server and five distinct lifetime sessions.

| Case | Echoes on each of the three healthy sessions | Longest healthy gap observed | Initial stalled-server sample | End |
| --- | ---: | ---: | --- | --- |
| Hold | 30 | 258 ms | 170/1,021 bulk done, write Pending | 5.37 s to the overlap fence, then released |
| Release | 17 | 236 ms | 170/1,021 bulk done, write Pending | All bulk verified and target closed |
| Timeout | 271 | 304 ms | 170/1,021 bulk done, write Pending | Server Deadline at 59.791 s after witness, close reason 1 |

The three stall witnesses each recorded 2,865,457 written bytes with the TCP Pending poll counter rising from 0 to 2. Every replacement verified one echo. All three runs passed reclamation and final shutdown checks. The operator pin adds offline replay, tighter evidence checks and the cross-host architecture check. The Rust runtime and original evidence remain traceable to their execution commit. The stricter verifier accepted all three original runs and a fresh release on the operator pin.

[Local raw archive](evidence/session_isolation_20261118/local-linux.tar.gz) · [Operator-pin release archive](evidence/session_isolation_20261118/operator-pin-release.tar.gz) · [Regression and build logs](evidence/session_isolation_20261118/)

## Prepare the pinned checkout on each host

In **OCI SSH Ubuntu** and **WSL Ubuntu**, run this block once on each machine. It uses the existing repository at `~/Spiral-load-hours` and creates a separate worktree. A previously created checkout must already match the pin. The pinned Rust toolchain, C compiler and OpenSSL build dependencies used for wire stall are prerequisites.

```bash
(
  set -eu
  pin=0950ecb629a9da413b40e06450a16a626f4ead3c
  repo="$HOME/Spiral-load-hours"
  dest="$HOME/Spiral-isolation"
  git -C "$repo" fetch origin refs/heads/main
  if [ ! -e "$dest" ]; then git -C "$repo" worktree add --detach "$dest" "$pin"; fi
  cd "$dest"
  test "$(git rev-parse HEAD)" = "$pin"
  test -z "$(git status --porcelain)"
  cargo build --release --locked -j 1 --manifest-path protocol_rust/Cargo.toml \
    --target-dir protocol_rust/target --features flow-diagnostics --bin spiral-lab
)
```

**OCI SSH Ubuntu** · Prepare a fresh 24-hour test identity. This uses the existing cross-host preparation workflow. Any earlier test identity is moved to a dated backup directory. Only public fixture data is fetched via SSH.

```bash
cd "$HOME/Spiral-isolation" &&
"$HOME/Spiral-load-hours/.venv-load/bin/python" -B \
  protocol_rust/validation/cross_host_smoke.py prepare-server --rotate-test-state
```

**WSL Ubuntu** · Start the three cases after OCI preparation. Enter the existing SSH alias or target and key path if prompted. The WSL controller creates and stops the remote supervisor and SSH forwards. Keep loopback ports 39401 and 39402 free on OCI.

```bash
(
  set -eu
  cd "$HOME/Spiral-isolation"
  output="$HOME/Spiral-isolation-results-$(date -u +%Y%m%dT%H%M%SZ)"
  python3 -B protocol_rust/validation/isolation.py run --case all --output "$output"
  python3 -B protocol_rust/validation/verify_isolation.py "$output.tar.gz"
  sha256sum "$output.tar.gz"
)
```

The operator prints the archive path. Case directories contain each client stdout/stderr, gate stdout/stderr (including server events), the ordered controller journal and the case result. The archive includes these, summary, public preparation data and a SHA-256 inventory. Failed cases retain partial logs and stop the batch. SSH setup failures precede case collection. Evidence from both hosts travels through the existing SSH channels to WSL. To send a result, use the printed archive.

**Windows PowerShell** · Copy that exact WSL archive into Downloads. Paste the printed Linux path when prompted.

```powershell
$archive = Read-Host 'Paste the full /home/user/...tar.gz path from WSL'
$src = (wsl.exe -d Ubuntu-24.04 -- wslpath -w "$archive").Trim()
$dest = Join-Path "$env:USERPROFILE\Downloads" (Split-Path -Leaf $src)
Copy-Item -LiteralPath $src -Destination $dest -ErrorAction Stop
Get-FileHash -Algorithm SHA256 -LiteralPath $dest
```
