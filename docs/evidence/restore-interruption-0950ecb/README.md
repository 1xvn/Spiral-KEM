# Interrupting publication of a restored TLS key

**Keep the entire interrupted directory inactive, even when both final names
and both approved fingerprints are present.** In one run the TLS file still
had its temporary name. In the other, both final names existed without a
successful restore report or an observed return from the directory sync.
A new directory restored from the same approved backups passed the local
session check.

The [earlier rename error](../leaf-and-restore-0950ecb/README.md#recovery-after-a-failed-second-publication)
returned control to the restorer, which removed its temporary file. Here the
restore process was killed. The [candidate's publication routine](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/src/keyfiles.rs#L155-L216)
syncs the file, renames it with `RENAME_NOREPLACE`, then syncs the parent.
The cleanup guard cannot run after SIGKILL.

## Observed results

One Debian 13 x86-64 host, Linux 6.18.64, overlayfs, Python 3.12.14 and
strace 6.13. The [retained release](../memory-0950ecb/summary.json) from
[0950ecb](https://github.com/1xvn/Spiral-KEM/commit/0950ecb629a9da413b40e06450a16a626f4ead3c)
had SHA-256 `9f7cad836a5010cd4f20a3b776db194821de526672d9874d04050b07381998d8`.
Its digest matched before and after the trial and through the live server's
executable link.

The [drill](drill.py) generated one disposable identity. It recorded the
authentication fingerprint from the public pin and the TLS SPKI fingerprint
from the certificate before backup. It backed up both roles separately,
removed the source key files, and restored the authentication key first in
each of two new inactive directories. One TLS restore per directory ran under
strace with a fixed signal injection. Each trace ends in SIGKILL. The traced
commands returned −9 to Python, with no output or success report.

| Signal injection | File sync | NOREPLACE rename | Parent sync | Directory observed after child exit |
|---|---|---|---|---|
| First `renameat2` | 0 | `?` | No call in trace | `auth.bin` and the synced temporary TLS file |
| Second `fsync` | 0 | 0 | `?` | `auth.bin` and `key.pem` |

A question mark denotes **no observed return value**. It establishes neither
completion nor a specific error. The [reader](readback.py) checked the exact
syscall order, temporary name, parent path and directory descriptor against
the original traces. Both authentication files retained their original inode
and bytes. All four files were regular, mode 0600, single-link and owned by
the test UID. Both observed TLS files matched the approved public fingerprint.
Treat a residual temporary file as private key material.

The harness never started either interrupted directory. It restored both
roles into a third empty directory, checked both fingerprints and reused the
original CA, leaf and pin. The [health fixture](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/key_recovery_tests.py#L254-L275)
requested one 64-byte echo. The [client](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/src/main.rs#L349-L373)
compared the received bytes. Both endpoints exited 0 with authenticated
CLOSE and zero live KEM keys. The server reported authentication key closure
and admission release. All nine ordinary commands exited 0. The harness
exited 0 after both expected terminations and removal of the temporary
fixture tree. Elapsed time was 0.517 seconds, with a 60 s outer limit and
5 s termination grace.

The [observation](observation.json) contains public fingerprints, command
results and trace digests. The activation decision belongs to the harness.
This test does not establish automatic quarantine, persistence after power
loss, secure media erasure, separate custody or production recovery. No
interrupted directory was promoted or retried in place. No existing service
or credential was used.

## Verify the published observation

Run from the root of a documentation checkout using Bash and Python 3.12.

```bash
set -euo pipefail
ev="$PWD/docs/evidence/restore-interruption-0950ecb"
(cd "$ev" && sha256sum --strict -c SHA256SUMS)
python3 -I -B "$ev/readback.py"
python3 -I -B "$ev/test_readback.py" -v
```

The offline check verifies the recorded fields. It cannot recompute private
file observations. With the two original traces we also ran
`python3 -I -B "$ev/readback.py" "$traces"` and verified both digests and
syscall sequences. The hashes identify files and do not authenticate authorship.

## Run a new drill

Use a non-root Linux test account with a private work path, GNU timeout,
strace supporting syscall injection on the test account's own children,
Python 3.12 with venv and pip, Rust 1.99.1, GCC and OpenSSL development
headers. This is opt-in and runs outside CI. It creates temporary keys and
interrupts only its own two restore commands. Keep the lab private. If
interrupted externally, treat the whole lab as potentially containing keys.

```bash
set -euo pipefail
umask 077
ulimit -c 0
ev="$PWD/docs/evidence/restore-interruption-0950ecb"
lab=$(mktemp -d)
echo "$lab"
git worktree add -q --detach "$lab/src" 0950ecb629a9da413b40e06450a16a626f4ead3c
mkdir "$lab/tmp"
cd "$lab/src"
python3 -m venv "$lab/venv"
py="$lab/venv/bin/python"
"$py" -m pip install -r protocol_v01/requirements.txt
"$py" -m pip check
rustup run 1.99.1 cargo build --release --locked --manifest-path protocol_rust/Cargo.toml \
  --target-dir "$lab/target" --bin spiral-lab
elf="$lab/target/release/spiral-lab"
sha256sum "$elf"
rc=0
TMPDIR="$lab/tmp" timeout -k 5s 60s "$py" -I -B "$ev/drill.py" "$elf" "$lab/traces" \
  > "$lab/observation.json" 2> "$lab/drill.err" || rc=$?
echo "$rc" > "$lab/exit"
test "$rc" = 0
cat "$lab/observation.json"
```

The recorded run reused the retained ELF in place of the build command.
New builds may produce a different digest. New keys and path names will
change fingerprints and trace hashes. The drill checks its own live result
before emitting JSON. The offline reader defaults to the published record.
A missing trace, an unexpected signal, or an incomplete health check fails
the drill. Do not interpret an outer timeout as the expected child signal.
