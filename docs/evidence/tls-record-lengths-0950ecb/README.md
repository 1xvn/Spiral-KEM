# Client TLS record lengths during the matched receive diagnostic

**Strict Memcheck failed in all four processes. The cause remains unresolved.**
The [previous control](../matched-tls-0950ecb/README.md) matched application
write sizes. This separate series used the same diagnostic executable and
checked how the client TLS stack divided each write into records.

## What the client observed

Each of the four connections produced the following sequence. The lengths
are the two-byte length fields from outbound TLSCiphertext headers. They
exclude the five bytes of the header itself.

| Client send, bytes | Outbound headers during that send | TLSCiphertext length, bytes |
|---:|---:|---:|
| 146 | 1 | 163 |
| 1,232 | 1 | 1,249 |
| 120 | 1 | 137 |
| 57 | 1 | 74 |

The [wrapper](observe_lengths.py) installs an OpenSSL message callback on
each fresh client context before the handshake. It only reads outbound
five-byte record headers during the four application sends. It checks the
outer type and legacy version, then keeps only the length grouped by send.
It ignores callback buffers for messages, including handshake and alert
contents. It uses private pyOpenSSL bindings specific to this environment.
The [original collector](../matched-tls-0950ecb/observe.py) still checks the
certificate, negotiation, application writes, command outcomes and resource
return. The four groups of sends are in collector order.

## What the server reported

The [extract](observations.json) includes the header groups, per-run log
hashes, numbered read markers, selected stack frames and error summaries.
The numbers below refer to the original combined Memcheck and marker logs.

| Run | Seconds | Pending at logical reads | First lines of printed contexts | Errors / contexts | Exit |
|---|---:|---|---|---:|---:|
| TLS 1 | 1.777 | 3, 5, 7, 9 | writev 19 | 4 / 1 | 99 |
| Spiral 2 | 2.976 | 3, 7 | decrypt 20 during read 5, writev 41 | 4 / 2 | 99 |
| Spiral 3 | 2.598 | 3, 5, 7 | writev 27, decrypt 58 during read 7 | 4 / 2 | 99 |
| TLS 4 | 1.606 | 3, 5, 7, 9 | writev 19 | 4 / 1 | 99 |

Both additional decrypt contexts occurred while reading a 40-byte header.
Their stacks include `Tls13MessageDecrypter`, `ReadProbe`, `ReadExact` and
`channel::Session`. Memcheck reported stack allocation in `eddsa_digest`
for all six contexts. That location does not establish causation. Each
server printed completion with zero active and pending connections and
zero live KEM keys. The collector exited 1 in 9.177 seconds.

All 16 observed sends produced one header each. Different outbound grouping
does not explain the observed differences within this series. Server poll
schedules differed. The client hook may affect timing. These observations
cannot establish identical transcripts, network delivery or server buffering,
map a warning to a particular encrypted record, or explain earlier runs.

## Evidence and reproduction

[Candidate source](https://github.com/1xvn/Spiral-KEM/commit/0950ecb629a9da413b40e06450a16a626f4ead3c),
Debian 13 x86-64, Linux 6.18.64, Rust 1.99.1, locked release profile with
the diagnostic overlay, Valgrind 3.24.0, glibc 2.41-12+deb13u4, Python
3.12.14, pyOpenSSL 26.4.0, cryptography 50.0.2 and client OpenSSL 4.0.3.
The four runs shared one disposable Ed25519 leaf and negotiated TLS 1.3
with `TLS_AES_256_GCM_SHA384`. The retained diagnostic executable had SHA-256
`a005358532bece988ac26a7e2f61c6917cda5a585db95e64e2b9f27399f23e21`.
The uninstrumented release was outside this measurement.

From a clean documentation checkout with Bash and Python 3.12, use the
[candidate Python requirements](https://github.com/1xvn/Spiral-KEM/blob/0950ecb629a9da413b40e06450a16a626f4ead3c/protocol_v01/requirements.txt)
for the callback tests. The archived observations can be checked with
the standard library alone.

```bash
set -euo pipefail
ev="$PWD/docs/evidence/tls-record-lengths-0950ecb"
old="$PWD/docs/evidence/matched-tls-0950ecb"
(cd "$old" && sha256sum --strict -c SHA256SUMS)
(cd "$ev" && sha256sum --strict -c SHA256SUMS)
python3 -I -B "$old/replay.py" | cmp - "$old/readback.txt"
python3 -I -B "$old/test_replay.py" -v
python3 -I -B "$ev/verify.py"
python3 -I -B "$ev/test_lengths.py" -v
```

Exit 0 verifies a record of failed diagnostics. The optional
`verify.py --originals LAB` check compared the published extract with the
original collector streams, header sidecar, logs, console output and exit
files. Local paths, raw logs and credentials are excluded from the public
extract. A digest checks content, not authorship.

For a **new** observation, follow the [diagnostic build instructions](../matched-tls-0950ecb/README.md#make-a-new-observation)
through the SHA-256 command inside the subshell. In that same shell,
replace the collector invocation and remaining lines inside the subshell
with the following commands. Keep the previous guide's `ev` pointing to
`matched-tls-0950ecb`. Use a new private lab each time.

```bash
rc=0
timeout -k 5s 330s python3 -I -B "$ev/../tls-record-lengths-0950ecb/observe_lengths.py" ../raw \
  > ../result.jsonl 2> ../err || rc=$?
echo "$rc" > ../exit
exit "$rc"
```

Each server has a 75 s limit and 5 s termination grace. Inspect all four
rows in `result.jsonl`, the per-send groups in `raw/headers.json` and the
individual logs and exits. An absent group, timeout or tool failure leaves
the comparison incomplete. New builds, keys, schedules and contexts can
differ. The verification script targets the saved observation only.
