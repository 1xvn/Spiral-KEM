# Separating the final application read from client TLS shutdown

**Both Spiral connections still printed a decrypt warning during an
application read.** In the [earlier series](../tls-receive-records-0950ecb/README.md)
the server processed encrypted lengths 74 and 19 during the same poll.
Here the client deferred TLS shutdown until the server had read the
17-byte body and returned Pending on its next, one-byte read. Both
warnings appeared before the client released that wait.

## Method

The [client wrapper](gate.py) uses the existing [header observer](../tls-record-lengths-0950ecb/observe_lengths.py)
and [four-connection collector](../matched-tls-0950ecb/observe.py).
It leaves the four application sends and the existing peer checks in place.
Immediately before calling the original TLS shutdown, it waits for a complete
server log prefix ending in the following read markers, in order.

```text
READ end 17
READ begin 1
READ pending
```

The wrapper saves the prefix byte count and SHA-256 and observes outbound
record lengths during the shutdown call. It reads only five-byte TLS headers
in the message callback. It neither decodes the encrypted payload nor
infers an alert type from the length. Each application send produced one
header with successive lengths 163, 1,249, 137 and 74. Each shutdown call
produced one outbound header of length 19. All lengths exclude the header.

Each connection used the same fresh Ed25519 leaf within this series and
negotiated TLS 1.3 with `TLS_AES_256_GCM_SHA384`. The retained diagnostic
ELF built from [0950ecb](https://github.com/1xvn/Spiral-KEM/commit/0950ecb629a9da413b40e06450a16a626f4ead3c)
with the previous overlays had SHA-256
`2c6d946449f3a8447d665edd2e4b15c922c3ef8c5f786ebd75294457ba77c1a7`.
The host ran Debian 13 x86-64, Linux 6.18.64, Python 3.12.14, Valgrind
3.24.0 and glibc 2.41-12+deb13u4. The loader and tool hashes matched
the earlier setup. No server rebuild or suppression was used.

## Results

In all four runs the server processed length 74 in read 7, poll 2, and
length 19 in read 9, poll 2. The [saved observations](observations.json)
retain log line numbers, selected symbols and hashes. Wait time includes
reading the local log. It is not a network latency measurement.

| Run | Client wait, ms | Printed contexts by server log line | Errors / contexts | Memcheck exit |
|---|---:|---|---:|---:|
| TLS 1 | 5.183 | writev 25 | 4 / 1 | 99 |
| Spiral 2 | 24.254 | writev 35, decrypt 67 | 4 / 2 | 99 |
| Spiral 3 | 32.596 | decrypt 9, decrypt 43, writev 65 | 7 / 3 | 99 |
| TLS 4 | 13.271 | writev 25 | 4 / 1 | 99 |

- Spiral 2 printed the warning inside the 74-byte interval at lines 65–83.
  The client saw Pending at 88 before shutdown. The server processed
  length 19 at 90–91.
- Spiral 3 printed the application warning inside the 137-byte interval at
  41–59, on read 5, poll 1. The client saw Pending at 101. Length 19
  followed at 103–104. A separate warning at line 9 fell inside the
  69-byte interval at 7–24 during TLS acceptance.
- Both application decrypt stacks included `Tls13MessageDecrypter`,
  `decrypt_incoming`, `ReadProbe`, `ReadExact` and `channel::Session`.
  Memcheck reported allocation in `eddsa_digest` for these contexts and
  the four writev contexts. It reported `fork_finish` for the TLS
  acceptance context. An allocation location does not establish cause.

**Strict diagnostics failed.** The collector exited 1 after 10.551 seconds.
Each server reported zero active and pending connections and zero live KEM
keys. The TLS-only runs printed no decrypt context. Memcheck groups errors,
so these associations describe printed contexts only.

Processing both lengths in one poll was unnecessary for the observed
application warnings. The wait changes scheduling, and the earlier series
used different ephemeral credentials and connections. This comparison
does not establish a component defect, a false positive, a rate or a fix.
It cannot assign new observations to the uninstrumented release.

## Offline checks

Use Bash and Python 3.12 in a clean documentation checkout.

```bash
set -euo pipefail
ev="$PWD/docs/evidence"
for d in matched-tls-0950ecb tls-record-lengths-0950ecb tls-receive-records-0950ecb tls-shutdown-polls-0950ecb; do
  (cd "$ev/$d" && sha256sum --strict -c SHA256SUMS)
done
python3 -I -B "$ev/tls-receive-records-0950ecb/receive.py"
python3 -I -B "$ev/tls-shutdown-polls-0950ecb/check_gate.py"
python3 -I -B "$ev/tls-shutdown-polls-0950ecb/test_gate.py" -v
```

Exit 0 verifies the evidence of failure. The [reader](check_gate.py)
checked the saved observations against the private collector files using
`check_gate.py --originals LAB`. That check additionally verifies the
log prefixes captured before client shutdown. The offline extract alone
cannot reconstruct those bytes. Hashes identify content, not authorship.

## New run

Use the [previous diagnostic build and environment](../tls-receive-records-0950ecb/README.md#make-a-separate-observation)
through the ELF checksum step, omitting the previous collector invocation.
Set `SERVER_SRC` to the absolute path of that private overlaid source tree
containing `protocol_rust/target/release/examples/matched_tls`. Use a new
output directory. Rebuilding can change the ELF digest.

```bash
set -euo pipefail
umask 077
ulimit -c 0
ev="$PWD/docs/evidence/tls-shutdown-polls-0950ecb"
out=$(mktemp -d)
echo "$out"
mkdir "$out/tmp"
export TMPDIR="$out/tmp"
cd "${SERVER_SRC:?set SERVER_SRC}"
sha256sum protocol_rust/target/release/examples/matched_tls
rc=0
timeout -k 5s 330s python3 -I -B "$ev/gate.py" "$out/raw" \
  > "$out/result.jsonl" 2> "$out/err" || rc=$?
echo "$rc" > "$out/exit"
exit "$rc"
```

The wait is bounded by two seconds and the existing client deadline. Each
server has a 75-second limit and five seconds of termination grace. Inspect
`raw/gates.json`, `raw/headers.json`, all four server logs, console streams,
tool exits, collector output and stderr together. Missing markers, timeout
or a partial run leave the comparison incomplete. The saved-run checker
expects this particular series. New observations may differ.
