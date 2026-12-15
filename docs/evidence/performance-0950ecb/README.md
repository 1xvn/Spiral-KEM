# Benchmark evidence

The build and measurements used the sources pinned in the accompanying report.
All timed operations ran on the same Linux x86-64 host and were pinned to CPU 0. The
native compiler log contains exact command lines. Release build logs and the
run commands, exit codes and elapsed times are included. The native C build was
prepared separately before sampling.

- `kem.stdout.gz` contains 990 original JSONL rows across 30 warmup and 300 measured exchanges per implementation.
- `channel.stdout.gz` contains the original JSONL events for 30 warmup and 300 measured loopback exchanges per profile, including Frodo TLS and wire events.
- `python-kem.json.gz` is the output of the existing OPT2 Python comparison. Its affinity field is hard-coded in the tool. The preserved command shows the actual taskset restriction.
- `dgh/` contains the arithmetic runner's original warmup, preparation and trial data plus an untimed byte-count check for its first fixture.
- `kat.stdout.gz` contains the official vector record numbers and pass/fail flags. `protocol-smoke.stdout` contains the result of the existing two-process TLS functional driver.
- `summary.json` is the aggregation of these inputs. `SHA256SUMS` covers the unmodified measurement records in gzip containers and the other evidence files.

The test identities were temporary. This directory carries timing, sizes,
public fixture hashes and check results.
