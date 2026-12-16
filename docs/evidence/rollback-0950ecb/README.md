# Cold rollback of a test identity after a failed start

**One local staging rollback passed.** On [0950ecb629a9da413b40e06450a16a626f4ead3c](https://github.com/1xvn/Spiral-KEM/commit/0950ecb629a9da413b40e06450a16a626f4ead3c)
a fresh client authenticated the previous server identity with its unchanged
CA and pin, verified one 64-byte echo after rollback and completed authenticated
CLOSE. Both endpoints exited 0. The same release ELF served both generations.

## Scope and evidence

The [earlier staging records](../../RELEASE_NOTES.ko.md) identify other
revisions. Their original archives were unavailable for this review.
The [cross-host restore](../restore-0950ecb/README.md) used a separate fixture.
Its [local regression log](../restore-0950ecb/regressions.txt) records a passing
bad-mode test but omits individual fingerprints and process lifetimes.
This run adds those observations for the authentication file case in the
[candidate test](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/key_recovery_tests.py#L705-L729)
under the [cold restart policy](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/KEY_RECOVERY.md#L72-L93).

The [pre-run limits](budget.json) allowed one failed start (5 s), two old
server starts (20 s each, 5 s for readiness), one client per healthy start
(10 s each), one worker per endpoint and 90 s overall with 5 s kill grace.
The [runner](drill.py) recorded 0.797 s internally on Debian 13 x86-64,
Linux 6.18.64, Python 3.12.14, cryptography 50.0.2. The [controller exit](controller.exit)
was 0. The [receipt](receipt.json) contains normalized commands, monotonic
timestamps in seconds and output hashes. The release binary reused from the
local recovery checks had SHA-256
`0a3cad2e855986d68011c43643f03c4c376594dbc5c5e22d0e54082e66d4b38b`
before and after. The runner checked the clean candidate tree, 188 selected
source files and lock file and matched each healthy server's running executable.

| Phase | Server PID / exit | Client PID / exit | Observation |
|---|---|---|---|
| Old baseline | 11684 / 0 | 11688 / 0 | One verified 64-byte echo and both closes. Both processes reaped before replacement. |
| New start | 11694 / 1 | No client | [Input error](new.stderr), [failure report](new.stdout) only. No readiness line, zero executed or rejected KEM jobs and zero live keys. |
| Old reactivated | 11699 / 0 | 11703 / 0 | New session, one verified 64-byte echo and both closes. Server admission released and signing key closed. Both live key counts zero. |

The failed process returned through `communicate` at 4551.172498302.
The runner checked that its PID was absent from procfs before the next
server launch at 4551.175652528. All five child PIDs were absent after
reaping. The runner removed the temporary fixture directory.

| Generation | SHA-256 of raw Ed25519 public key | SHA-256 of TLS DER SubjectPublicKeyInfo |
|---|---|---|
| Approved old, before and after | `25eb8948098bcc7e9caf35adbdba87478e4be3df3cc2a993971eb1eea223834f` | `7fe9ed7d003b624857dda257cef21c27b39895ac225db2c54e780aeeba203898` |
| New, never active | `af37329e6d80613b402ce42a734324716f2fa4d3db593253a2a08fe4df17f3c6` | `a301a1a017551f5394acd128794ebb86464cc8ea9a7337ff9cbc45690626d178` |

The runner created two unrelated disposable identities, rederived the public
keys, saved the old approval separately and cached read-only client trust
before the baseline. Only the new fixture's `auth.bin` was changed to
0644 inside a private 0700 directory. The CLI reports a generic input error.
The controlled change, [FD mode check](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/src/keyfiles.rs#L53-L65)
and [load before bind](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/src/main.rs#L399-L410)
support attribution. The runner restored the test file mode for inspection
without starting that generation again.

The old pin was unrevoked and valid, the chain, public fingerprints and
cached trust still matched, and both server launches used the old paths.
The [client](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/src/main.rs#L281-L304)
required server authentication. Each pair agreed on session, transcript and
binding digests. The two sessions had different IDs. The [echo check](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/src/main.rs#L357-L374)
compared bytes before CLOSE. Active generation is inferred from these checks
and arguments. Both one-shot servers exited after service.

## Verification

From a documentation checkout on Linux with Bash, Git and Python 3.12,
replay the saved run without opening a socket.

```bash
set -euo pipefail
ev="$PWD/docs/evidence/rollback-0950ecb"
(cd "$ev/../restore-0950ecb" && sha256sum -c SHA256SUMS)
(cd "$ev" && sha256sum -c SHA256SUMS)
python3 -I -B "$ev/replay.py" | cmp - "$ev/replay.txt"
timeout -k 5s 60s python3 -B -m unittest discover -s protocol_rust/validation -p test_cross_host_smoke.py -v
```

[Offline checks](replay.py) and [18 negative controls](replay.txt) exited 0.
The additional local check `python3 -I -B "$ev/replay.py" --raw raw/trial`
[matched](raw-check.txt) five process records and ten stdout/stderr streams
against this receipt. The successful streams contain raw session identifiers
and stay private. Public replay checks consistency only. The [prior results](recheck.txt)
were checked against the same local binary and candidate sources (11 key
operations and 20 recovery tests, no skips). The [13 contract tests](contracts.stderr)
ran again with exit 0. The prior full rotation suite was reused to keep this
drill to one failed start.

To repeat on an isolated non-root Linux account with Rust 1.99.1, Cargo,
GCC, OpenSSL development headers, pkg-config and Python venv, start in
a checkout containing this note and the candidate Git object. Use a local
filesystem meeting the private directory policy. These commands create a
new private result directory. Each run generates new identities and logs.

```bash
set -euo pipefail
umask 077
ev="$PWD/docs/evidence/rollback-0950ecb"
lab=$(mktemp -d "$HOME/rollback.XXXXXXXX")
git worktree add --quiet --detach "$lab/src" 0950ecb629a9da413b40e06450a16a626f4ead3c
python3 -m venv "$lab/.venv"
"$lab/.venv/bin/python" -m pip install -r "$lab/src/protocol_v01/requirements.txt"
(cd "$lab/src" && rustup run 1.99.1 cargo build --release --locked -j 1 --manifest-path protocol_rust/Cargo.toml --target-dir ../target --bin spiral-lab)
sha256sum "$lab/target/release/spiral-lab"
read -r -p 'Approved local test build SHA-256 ' elf
timeout -k 5s 90s "$lab/.venv/bin/python" -I -B "$ev/drill.py" "$lab" "$lab/trial" --elf "$elf"
printf '%s\n' "$lab/trial/receipt.json"
```

The recorded run used the existing build and default pinned ELF digest.
The replay script targets the archived receipt. A different build or run
needs separate review. This exercise used one UID and loopback only. It
does not establish production authorization, recovery of a compromised
identity, target-host behavior, software or data rollback, or secure erasure.
