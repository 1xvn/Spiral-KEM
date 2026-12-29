# Server TLS record processing during read polls

**Strict Memcheck failed on all four connections. The cause remains unresolved.**
A single server read poll processed two encrypted records in both Spiral
connections. The new markers place one printed decrypt warning inside
processing of a 74-byte record and the other inside a 137-byte record.
A read marker alone would not distinguish the two records in the first case.

## What the probes measure

This series reuses the [client header observer](../tls-record-lengths-0950ecb/README.md)
and [server poll overlay](../matched-tls-0950ecb/README.md).
The [additional diagnostic overlay](prepare.py) marks entry to the active
decrypter in rustls `RecordLayer::decrypt_incoming` and its successful return.
It reports the encrypted payload length already available to rustls.
The markers contain no payload, tag, sequence number or key material.
They use the same stderr stream as the server poll markers and Memcheck.
They record event order, not wall-clock times.

Each server accepted one loopback connection with the same disposable
Ed25519 leaf, TLS 1.3 and `TLS_AES_256_GCM_SHA384`. During the four client
application sends per connection, the observer reported one TLS header
per send with lengths 163, 1,249, 137 and 74 bytes, excluding the header.
Each length occurred exactly once in the same order on the server.
The server also processed lengths 69 and 19 outside this set. We assign
neither of those records to a client application send.

## Results

A pair such as 7/2 denotes logical read 7, poll attempt 2. An earlier poll
for that read returned Pending. Pre means before the server setup marker.
Numbers in the warning column are original log lines. The
[extract](observations.json) includes marker positions, selected stack
symbols, command results, tool summaries and log digests.

| Run | 69, 163 | 1,249 | 137 | 74 | 19 | Printed contexts | Errors / contexts | Seconds |
|---|---|---|---|---|---|---|---|---|
| TLS 1 | Pre | 3/2 | 5/2 | 7/2 | 9/2 | writev 25 | 4 / 1 | 1.820 |
| Spiral 2 | Pre | 3/2 | 5/2 | 7/2 | 7/2 | writev 35, decrypt 67 | 4 / 2 | 2.588 |
| Spiral 3 | Pre | 3/2 | 5/1 | 7/2 | 7/2 | decrypt 27, writev 49 | 5 / 2 | 2.405 |
| TLS 4 | Pre | 3/2 | 5/2 | 7/2 | 9/2 | writev 25 | 4 / 1 | 1.681 |

- In Spiral 2, the 40-byte read resumed at line 64. The 74-byte
  interval at 65–83 contained the warning at 67. The 19-byte interval at
  84–85 followed before the read returned at 86.
- In Spiral 3, the 40-byte read started at 24. The 137-byte interval at
  25–43 contained the warning at 27, before the read returned at 44.
  This read had no preceding Pending poll.
- Both printed decrypt stacks included `Tls13MessageDecrypter`,
  `decrypt_incoming`, `poll_fill_buf`, `ReadProbe`, `ReadExact` and
  `channel::Session`. Memcheck reported a stack allocation in `eddsa_digest`
  for all six contexts. This does not identify the cause. Memcheck groups
  repeated errors, so the intervals locate printed contexts only.
- Each server reported zero active and pending connections and zero live
  KEM keys. All four Memcheck exits were 99. The collector exited 1 after
  8.725 seconds. There were no suppressed errors in the final summaries.

The instrumented ELF differs from the earlier diagnostic and from the
unmodified release. Logging can affect code layout, buffering and scheduling.
These results do not identify which encrypted record produced any historical
warning, establish a frequency, or attribute a defect to a component.

## Verify the saved run

From a clean documentation checkout with Bash and Python 3.12, run

```bash
set -euo pipefail
ev="$PWD/docs/evidence"
for d in matched-tls-0950ecb tls-record-lengths-0950ecb tls-receive-records-0950ecb; do
  (cd "$ev/$d" && sha256sum --strict -c SHA256SUMS)
done
python3 -I -B "$ev/tls-receive-records-0950ecb/receive.py"
python3 -I -B "$ev/tls-receive-records-0950ecb/test_receive.py" -v
```

Exit 0 verifies a complete record of diagnostic failures. The separate
`receive.py --originals LAB` check compared this extract with private logs,
header groups, collector output, console streams and exits. File hashes
check bytes and do not authenticate the author. The reader checks this
archive only. Raw logs and host paths stay private.

## Make a separate observation

We used the [candidate](https://github.com/1xvn/Spiral-KEM/commit/0950ecb629a9da413b40e06450a16a626f4ead3c)
on Debian 13 x86-64, Linux 6.18.64, Rust 1.99.1, rustls 0.23.46,
Valgrind 3.24.0, glibc 2.41-12+deb13u4, Python 3.12.14 and client
OpenSSL 4.0.3. The Cargo lockfile remained unchanged. The diagnostic ELF
SHA-256 was `2c6d946449f3a8447d665edd2e4b15c922c3ef8c5f786ebd75294457ba77c1a7`.
The initial compile exited 101 because the logging macro required an explicit
`std::` qualifier. With that correction the build exited 0. No connection
was attempted on the failed build.

Use a non-root test account with a populated Cargo cache, the
[candidate Python dependencies](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_v01/requirements.txt)
and the [Valgrind and loader settings](../matched-tls-0950ecb/README.md#make-a-new-observation)
for `VG`, `VALGRIND_LIB` and `LIB`. Use an absolute private lab path without
single quotes. The preparation step verifies the archived crate against
the locked checksum before extracting a disposable copy. The Cargo path
override applies only to this command.

```bash
set -euo pipefail
umask 077
ulimit -c 0
ev="$PWD/docs/evidence"
lab=$(mktemp -d)
echo "$lab"
mkdir "$lab/src" "$lab/tmp"
export TMPDIR="$lab/tmp"
git archive 0950ecb629a9da413b40e06450a16a626f4ead3c | tar -xf - -C "$lab/src"
python3 -I -B "$ev/matched-tls-0950ecb/overlay.py" "$lab/src"
python3 -I -B "$ev/tls-receive-records-0950ecb/prepare.py" \
  "${CARGO_HOME:-$HOME/.cargo}"/registry/cache/index.crates.io-*/rustls-0.23.46.crate "$lab/vendor"
(
  cd "$lab/src"
  timeout -k 5s 600s rustup run 1.99.1 cargo build \
    --config "paths=['$lab/vendor/rustls-0.23.46']" --locked --offline --release -j 2 \
    --manifest-path protocol_rust/Cargo.toml --target-dir protocol_rust/target \
    --example matched_tls > ../build.out 2> ../build.err
  elf=protocol_rust/target/release/examples/matched_tls
  grep -aFq 'RECORD begin' "$elf"
  sha256sum protocol_rust/Cargo.lock "$elf"
  rc=0
  timeout -k 5s 330s python3 -I -B "$ev/tls-record-lengths-0950ecb/observe_lengths.py" \
    ../raw > ../result.jsonl 2> ../err || rc=$?
  echo "$rc" > ../exit
  exit "$rc"
)
```

Each server has a 75-second limit with five seconds of termination grace.
Inspect the new lab's `raw/headers.json`, `raw/*.log`, console output, exit
files, `err` and `result.jsonl` together. Incomplete or ambiguous records
leave the comparison unresolved. A collector exit alone cannot distinguish
warnings from a failed measurement. A new series may have different results.
