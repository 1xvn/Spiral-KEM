# TLS read sizes in a shared diagnostic executable

**Strict Memcheck failed in all four processes.** The TLS-only size control
printed a write warning in both runs. Each Spiral process also printed a
decrypt warning while polling a 40-byte application header. Neither the
root cause nor a fix is established.

The [earlier controls](../leaf-and-restore-0950ecb/README.md) used separate
executables and different read sizes. This comparison built one new
diagnostic example from [0950ecb](https://github.com/1xvn/Spiral-KEM/commit/0950ecb629a9da413b40e06450a16a626f4ead3c).
Its SHA-256 was
`a005358532bece988ac26a7e2f61c6917cda5a585db95e64e2b9f27399f23e21`.
Neither retained release executable was rebuilt or replaced by the observation
code. Logging, the additional path and different code layout can affect the
observations. No result here changes the retained release verdict.

## Conditions

One Debian 13 x86-64 host, Linux 6.18.64, GCC 14.2, Rust 1.99.1, locked
release profile, rustls 0.23.46, tokio-rustls 0.26.6, ring 0.17.14,
Python 3.12.14, Valgrind 3.24.0 and glibc 2.41-12+deb13u4.
The [collector](observe.py) used the candidate
[identity and client fixtures](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_rust/interop.py#L43-L116).
Each fresh server accepted one loopback connection. All four clients checked
the same temporary Ed25519 certificate against the CA, hostname and generated
leaf. All negotiated TLS 1.3 with `TLS_AES_256_GCM_SHA384`. The same
[server](matched_tls.rs) performed TLS acceptance and exporter setup in both
modes. The TLS control did no Spiral exchange or KEM work.

The clients made four application writes of 146, 1,232, 120 and 57 bytes.
The [TLS-only control](transport.inc) used fixed padding for setup and echoed
120 bytes and a 57-byte trailer. The Spiral path verified the handshake,
echoed one 64-byte DATA message in a 120-byte frame and authenticated CLOSE.
Both completed TLS shutdown. Each process reported zero active and pending
connections and zero live KEM keys before exit. Memcheck still returned 99.
Each server had a 75 s limit with 5 s termination grace. No trial was discarded.

## Observations

Numbers in the context column are original log lines. The [extract](observations.json)
includes each log's SHA-256 and line-numbered symbols. The first printed
context can precede application reads. Memcheck groups repeated errors.

| Run | Elapsed s | Errors / contexts | Printed contexts in order | Polls returning Pending, by logical read |
|---|---:|---:|---|---|
| 1 TLS | 1.871 | 4 / 1 | writev 19–46 | 3, 5, 7, 9 |
| 2 Spiral | 2.425 | 6 / 3 | TLS accept decrypt 8–20, read 5 decrypt 35–49, writev 56–83 | 3, 7 |
| 3 Spiral | 2.446 | 4 / 2 | writev 27–54, read 7 decrypt 58–72 | 3, 5, 7 |
| 4 TLS | 1.440 | 4 / 1 | writev 19–46 | 3, 5, 7, 9 |

All four sequences at the server's decrypted stream requested
`40, 106, 40, 1192, 40, 80, 40, 17, 1` bytes. The first eight requests filled
their buffers. The final read returned zero. The [overlay](overlay.py)
brackets each poll on this stream. Run 2 reported the application warning
between lines 33 and 51, before the 80-byte body. Run 3 reported it between
lines 56 and 74, before the 17-byte body. The stack included
`Session::start`, `ReadExact`, `ReadProbe`, tokio-rustls `poll_fill_buf` and
rustls `Tls13MessageDecrypter::decrypt`. Each of those two contexts and
every `writev` warning reported a stack allocation in `eddsa_digest`.
The separate decrypt warning during TLS acceptance in run 2 reported
`fork_finish`. An allocation site does not establish causation.

The TLS-only path performed sequential reads and writes. Spiral used
separate record tasks. Poll schedules, transcripts, ciphertexts and TLS
record boundaries were uncontrolled. A read marker cannot identify the TLS
record that produced a diagnostic. The two controls do not rule out the
earlier TLS-only decrypt observations or establish a Spiral-specific defect.

## Verify the archived observations

From a clean documentation checkout, with Bash and Python 3.12, run

```bash
set -euo pipefail
ev="$PWD/docs/evidence/matched-tls-0950ecb"
(cd "$ev" && sha256sum --strict -c SHA256SUMS)
python3 -I -B "$ev/replay.py" | cmp - "$ev/readback.txt"
python3 -I -B "$ev/test_replay.py" -v
```

The [archive reader](replay.py) checks this particular observation set.
Exit 0 verifies the evidence of failed diagnostics. The additional private
check `python3 -I -B "$ev/replay.py" --originals "$lab"` compared the extract
with the original ELF, collector output and exit, four console streams, log
hashes and tool exits. Raw streams and local paths stay private. The hashes
identify bytes and do not authenticate their author.

## Make a new observation

Use a non-root Linux account, the [candidate dependencies](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_v01/requirements.txt)
in a Python environment and a populated Cargo cache. Export absolute paths
`VG` (Valgrind executable), `VALGRIND_LIB` (its tool directory) and `LIB`
(directory with the matching debug-enabled loader and libc).
The [overlay](overlay.py) is for a disposable Git archive only.
The [probe](transport.inc) adds sizes and poll outcomes to the same file
descriptor as Memcheck. It never prints the buffers.

```bash
set -euo pipefail
umask 077
ev="$PWD/docs/evidence/matched-tls-0950ecb"
lab=$(mktemp -d)
echo "$lab"
mkdir "$lab/src"
git archive 0950ecb629a9da413b40e06450a16a626f4ead3c | tar -xf - -C "$lab/src"
python3 -I -B "$ev/overlay.py" "$lab/src"
(
  cd "$lab/src"
  timeout -k 5s 600s rustup run 1.99.1 cargo build --release --locked --offline -j 2 \
    --manifest-path protocol_rust/Cargo.toml --target-dir protocol_rust/target \
    --example matched_tls > ../build.out 2> ../build.err
  sha256sum protocol_rust/target/release/examples/matched_tls
  rc=0
  timeout -k 5s 330s python3 -I -B "$ev/observe.py" ../raw > ../result.jsonl 2> ../err || rc=$?
  echo "$rc" > ../exit
  exit "$rc"
)
```

The diagnostic build exited 0. The collector exited 1. Inspect all four rows
and exits before interpreting any nonzero status. A missing row or tool error
leaves that comparison incomplete. The exact contexts, hashes and schedule
may change on a fresh run. The archive reader is specific to the saved run.
