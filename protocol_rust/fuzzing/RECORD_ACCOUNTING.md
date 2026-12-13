# Counting record callbacks and default mutations

This optional Linux check measures one local execution. It uses the three valid public
[control inputs](record_control.py) as seeds, then lets the default libFuzzer dispatcher
select mutations. Subsequent inputs can be rejected. The existing Rust target checks
outcomes and state against the independent Rust model. A separate replay compares
the final saved inputs with the Python reference. The normal workflow and its
corpus selection are unchanged.

## Reproduce

From a clean checkout on Linux x86-64, use Python 3.12, GNU C++ with ASan,
binutils, OpenSSL development files and the [existing build prerequisites](../FUZZ_RECORDS.md).
The [runner](record_live.py) requires a fresh output path. It builds the pinned
libFuzzer archive from a separate copy of the crate and checks the crate digest before
extraction. The nightly installer and Cargo may need network access.

```bash
set -eu
work=$(mktemp -d)
tools="$work/nightly"
python3 -B -S protocol_rust/fuzzing/install_toolchain.py --prefix "$tools"
RUSTC="$tools/bin/rustc" "$tools/bin/cargo" fetch --locked --manifest-path protocol_rust/fuzz/Cargo.toml --target x86_64-unknown-linux-gnu
crate=$(find "${CARGO_HOME:-$HOME/.cargo}/registry/cache" -name libfuzzer-sys-0.4.10.crate -print -quit)
test -f "$crate"
python3 -B -S -m unittest protocol_rust.fuzzing.test_record_live -v
python3 -B -S -m protocol_rust.fuzzing.record_live "$tools" "$crate" "$work/run"
cat "$work/run/result.json"
```

## What the counters mean

* A dispatch attempts one or more [selected function calls](https://github.com/rust-fuzz/libfuzzer/blob/217dc97fb5943c700530d4559d897040f27db93d/libfuzzer/FuzzerMutate.cpp#L541-L560).
  Each call adds one attempt, including the first call. Each dispatch logs its
  total on return. A positive size at most MaxSize is a success, even if bytes
  did not change. Exhausting 100 failed calls produces one fallback. Failed
  calls equal attempts minus successes. Retries count calls after each first
  call and equal attempts minus dispatches. A fallback is a returned result,
  not another call.
* In this single-process configuration with no focus mask, [the main loop](https://github.com/rust-fuzz/libfuzzer/blob/217dc97fb5943c700530d4559d897040f27db93d/libfuzzer/FuzzerLoop.cpp#L745-L769)
  increments the parent slot's NumExecutedMutations once per applied result.
  The optional [corpus statistics](https://github.com/rust-fuzz/libfuzzer/blob/217dc97fb5943c700530d4559d897040f27db93d/libfuzzer/FuzzerCorpus.h#L326-L334)
  print that field as runs. Replacement retains the slot and deletion clears
  the input without dropping the counter. Check every slot, including zero-size
  slots, and compare the sum with successes plus fallbacks. Neither the succ
  field nor the number of files saved to disk counts attempts.
* LIVE records a callback index, input length and the actual length of the
  [completed steps array](../fuzz/record_checks.rs), including modeled
  rejections. Independently check the number of full four-byte commands after
  the two header bytes. INITED separates the initial callbacks (including
  the empty input) from later callbacks. A leak check can invoke a callback
  again. The live total includes every invocation. Saved-corpus replay steps
  are reported separately. The record grammar's mutate opcode is unrelated
  to dispatcher call counts.

The standalone [dispatcher control](dispatcher_control.cpp) uses the same
instrumented archive with a deterministic test function linked only into the
unit executable. The Rust step control checks the empty input and the three
fixtures without running a search. Only after both controls and the protocol
coverage audit pass does the driver launch the measurement. The driver requires
2,000 callbacks within 10 seconds and bounds the replay process separately at
10 seconds. The build and offline Python checks are outside these intervals.

## Scope

Logging and a separate engine build can change timing, layout, corpus selection
and coverage feedback. The observations describe this execution only. They
cannot establish identical search trajectories, throughput or missing counts
for historical CI runs. The driver writes logs, binary and source hashes,
command lines and timings under the new output directory. SHA256.json covers
the files outside build, excluding the manifest itself.

## Observed run

Base [249343b](https://github.com/1xvn/Spiral-KEM/commit/249343b3b4c9f4efe3c1a85493dea1c644fae8c8),
measurement [40443a2](https://github.com/1xvn/Spiral-KEM/commit/40443a2938f95c36ab8b369626556f2c6626f56c).
Linux x86-64, Python 3.12.14, GNU C++ 14.2.0, Rust 1.101.0-nightly
(c980177d8), libfuzzer-sys 0.4.10. The [dispatcher test](evidence/record-live/dispatcher-control.log)
returned success on attempt 2 and fallback on attempt 100 of the next dispatch.
The [Rust control](evidence/record-live/step-control.log.gz) recorded 0, 3, 3 and
4 steps. All nine unit tests passed. The release replay build warned that
count_live was unused. Only the live target calls it in the release build.
The live executable contained no defined custom mutator or crossover symbol.

| Observation | Result |
|---|---:|
| Requested / observed callbacks | 2,000 / 2,000 |
| Initialization callbacks / steps | 4 / 10 |
| Subsequent callbacks / steps | 1,996 / 5,710 |
| Total live steps | 5,720 |
| Attempts / successful calls / failed calls | 2,972 / 1,996 / 976 |
| Retries / fallbacks | 976 / 0 |
| Applied results / sum of runs across 55 slots | 1,996 / 1,996 |
| Replay files / replay steps | 55 / 166 |
| Replay accepted / rejected / model mismatches | 8 / 47 / 0 |
| Engine elapsed / process limit | 0.920624 s / 10 s |
| Replay elapsed / process limit | 0.115472 s / 10 s |

All recorded subprocesses and the driver exited with code 0. See the
[commands, hashes and timings](evidence/record-live/result.json),
[coverage audit](evidence/record-live/coverage.json), [engine log](evidence/record-live/engine.log.gz)
and [replay log](evidence/record-live/replay.log.gz). Paths in the report
describe the measurement host. The public subset omits build products,
the corpus, compiler invocation trace and disassembly. To verify this subset
without rerunning the engine, use the hashes of the **uncompressed** logs.

```bash
set -eu
e=protocol_rust/fuzzing/evidence/record-live
tmp=$(mktemp -d)
cp "$e"/*.json "$e"/*.log "$e"/SHA256SUMS "$tmp/"
gzip -dc "$e/engine.log.gz" > "$tmp/engine.log"
gzip -dc "$e/replay.log.gz" > "$tmp/replay.log"
gzip -dc "$e/step-control.log.gz" > "$tmp/step-control.log"
(cd "$tmp" && sha256sum -c SHA256SUMS)
```
