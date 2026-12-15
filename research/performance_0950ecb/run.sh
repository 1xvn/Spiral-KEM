#!/usr/bin/env bash
# Invoke with taskset on a single available CPU and use fresh output storage.
set -euo pipefail
umask 077
kit=$(dirname "$(realpath "$0")")
src=$(realpath "${1:?clean candidate checkout required}")
frodo=$(realpath "${2:?clean Frodo checkout required}")
out=$(realpath -m "${3:?new output directory required}")
python_bin=$(command -v python3)
test "$(git -C "$src" rev-parse HEAD)" = 0950ecb629a9da413b40e06450a16a626f4ead3c
test "$(git -C "$frodo" rev-parse HEAD)" = e1edeb3af1fae0d5727683bd2f5465280ec2437a
test -z "$(git -C "$src" status --porcelain)"
test -z "$(git -C "$frodo" status --porcelain)"
"$python_bin" -c 'import os; assert len(os.sched_getaffinity(0)) == 1'
mkdir "$out"
mkdir "$out"/{evidence,native,build-src}
ev="$out/evidence"
export SPIRAL_FRODO_SOURCE="$frodo" CARGO_TARGET_DIR="$out/target" CC=gcc
git -C "$src" archive HEAD | tar -x -C "$out/build-src"
cp "$kit/channel.rs" "$out/build-src/protocol_rust/examples/channel_benchmark.rs"
(cd "$frodo" && sha256sum -c "$src/protocol_rust/frodo1344-source.sha256" &&
 sha256sum FrodoKEM/KAT/PQCkemKAT_43088_shake.rsp &&
 git hash-object FrodoKEM/KAT/PQCkemKAT_43088_shake.rsp) > "$ev/frodo-inputs.txt"
test "$(tail -2 "$ev/frodo-inputs.txt" | head -1 | cut -d ' ' -f 1)" = 05cdb3dad681f448da3b86eaa8404e6555593199b4311b6738fcfabf79f288dd
test "$(tail -1 "$ev/frodo-inputs.txt")" = 7029108ac9137d9c2dcf74bbfe95332250973496
git -C "$src" rev-parse HEAD > "$ev/candidate.txt"
git -C "$frodo" rev-parse HEAD > "$ev/frodo.txt"
date -u +%FT%TZ > "$ev/started.txt"
uname -srmo > "$ev/uname.txt"
lscpu > "$ev/lscpu.txt"
taskset -pc $$ > "$ev/affinity.txt"
gcc --version > "$ev/gcc.txt"
ldd --version > "$ev/libc.txt"
openssl version -a > "$ev/openssl.txt"
rustup run 1.99.1 rustc -Vv > "$ev/rustc.txt"
"$python_bin" -VV > "$ev/python.txt"
sha256sum "$src/protocol_rust/Cargo.lock" "$kit"/{kem.c,channel.rs,channel.py,build-kem.sh} > "$ev/build-inputs.txt"

logged() {
    local label=$1 seconds=$2 rc=0
    shift 2
    printf '%q ' timeout "$seconds" "$@" > "$ev/$label.command"
    printf '\n' >> "$ev/$label.command"
    {
        TIMEFORMAT="real_seconds %R"
        time timeout "$seconds" "$@" > "$ev/$label.stdout" 2> "$ev/$label.stderr"
    } 2> "$ev/$label.time" || rc=$?
    printf '%s\n' "$rc" > "$ev/$label.exit"
    return "$rc"
}
cd "$out/build-src"
cargo=(rustup run 1.99.1 cargo)
common=(--release --locked --manifest-path protocol_rust/Cargo.toml --features frodo1344-research)
logged kat 900 "${cargo[@]}" test "${common[@]}" --lib ffi::frodo::tests -- --nocapture --test-threads=1
logged rust-build 900 "${cargo[@]}" build "${common[@]}" --example channel_benchmark --example frodo_loopback --bin spiral-lab
release="$CARGO_TARGET_DIR/release"
logged protocol-smoke 100 "$python_bin" -B "$kit/channel.py" "$src" "$release/examples/frodo_loopback" --smoke-legacy "$release/spiral-lab"
logged native-build 120 bash "$kit/build-kem.sh" "$src" "$frodo" "$out/native"
sha256sum "$out/native/kem" "$release"/{examples/channel_benchmark,examples/frodo_loopback,spiral-lab} > "$ev/binaries-before.txt"
ldd "$out/native/kem" > "$ev/kem.ldd"
ldd "$release/examples/channel_benchmark" > "$ev/channel.ldd"
awk '$1 == "libcrypto.so.3" || $1 == "libc.so.6" {print $3}' "$ev/kem.ldd" |
    xargs -r sha256sum > "$ev/libraries.sha256"
logged kem 180 "$out/native/kem"
logged channel 250 "$python_bin" -B "$kit/channel.py" "$src" "$release/examples/channel_benchmark"
cd "$src"
logged dgh 180 "$python_bin" -B code/dgh_rrt/compare_arithmetic.py "$ev/dgh"
"$python_bin" -B "$kit/dgh-sizes.py" "$src" "$ev/dgh" > "$ev/dgh/wire-sizes.json"
cd "$out/build-src"
logged python-kem 180 "$python_bin" -B code/opt2/compare_spiral_opt2_mlkem.py --warmup 30 --rounds 300
outputs=(code/opt2/Spiral_opt2_MLKEM_comparison_*.json)
test "${#outputs[@]}" = 1
cp "${outputs[0]}" "$ev/python-kem.json"
sha256sum -c "$ev/binaries-before.txt" > "$ev/binaries-after.txt"
cd "$src"
git status --porcelain > "$ev/candidate-status.txt"
git -C "$frodo" status --porcelain > "$ev/frodo-status.txt"
test ! -s "$ev/candidate-status.txt"
test ! -s "$ev/frodo-status.txt"
date -u +%FT%TZ > "$ev/finished.txt"
"$python_bin" -B "$kit/summarize.py" "$ev" > "$ev/summary.json"
cat "$ev/summary.json"
