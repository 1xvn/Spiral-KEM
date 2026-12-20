#!/usr/bin/env bash
# Reproduce the four local builds and the existing disposable-key regression suites.
set -euo pipefail
umask 077
[[ $EUID != 0 && $(uname -s) == Linux ]] || { echo 'Use a non-root Linux account.' >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd -P)
repo=$(git -C "$here" rev-parse --show-toplevel)
drill="$here/../recovery-publication-0950ecb"
pin=0950ecb629a9da413b40e06450a16a626f4ead3c
lock=d696e7f0adeac76f839eee9aaece66f18139876fd6b20374b600b89665b84428
lab=$(mktemp -d /tmp/spiral-remap.XXXXXXXX)
echo "Lab directory $lab"
mkdir "$lab/runs"
unset CARGO_ENCODED_RUSTFLAGS RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER
export LC_ALL=C TZ=UTC CARGO_NET_OFFLINE=true
# Keep the literal flags identical across all builds.
roots=("$lab/src-a" "$lab/src-b" "$lab/third-checkout")
export RUSTFLAGS="--remap-path-prefix=${roots[0]}=/spiral-src --remap-path-prefix=${roots[1]}=/spiral-src --remap-path-prefix=${roots[2]}=/spiral-src"
export CFLAGS="-fmacro-prefix-map=${roots[0]}=/spiral-src -fmacro-prefix-map=${roots[1]}=/spiral-src -fmacro-prefix-map=${roots[2]}=/spiral-src"
shared=()
for crate in digest hmac hkdf ed25519-dalek curve25519-dalek; do
    shared+=(--config "patch.crates-io.$crate.path=\"$lab/src-a/third_party/rustcrypto/$crate\"")
done

build() (
    label=$1 root=$2
    shift 2
    d="$lab/runs/$label"
    mkdir "$d"
    if [[ $label != b2 ]]; then
        git -C "$repo" worktree add -q --detach "$root" "$pin"
    fi
    cd "$root"
    git rev-parse HEAD HEAD^{tree} > "$d/source"
    [[ $(git rev-parse HEAD) == "$pin" && ! -e protocol_rust/target ]]
    test -z "$(git status --porcelain)"
    echo "$lock  protocol_rust/Cargo.lock" | sha256sum -c -
    rc=0
    start=$(date +%s%N)
    timeout -k 5s 600s strace -qq -f -s 1000000 -e trace=execve -o "$d/execve" \
        rustup run 1.99.1 cargo build --release --locked -j 2 \
        --manifest-path protocol_rust/Cargo.toml --target-dir protocol_rust/target \
        --bin spiral-lab --example tls_control "$@" > "$d/out" 2> "$d/err" || rc=$?
    echo "$(( $(date +%s%N) - start ))" > "$d/time_ns"
    echo "$rc" > "$d/exit"
    if ((rc)); then tail -n 15 "$d/err" >&2; exit "$rc"; fi
    sha256sum protocol_rust/target/release/spiral-lab | tee "$d/sha"
    sha256sum protocol_rust/target/release/build/spiral-protocol-*/out/*-spiral_native.o > "$d/c.sha"
    test -z "$(git status --porcelain)"
)

check_build() (
    d="$lab/runs/$1"
    root=$2
    elf=$3/release/spiral-lab
    check_hash() { test "$(sha256sum < "$elf" | cut -d' ' -f1)" = "$(cut -d' ' -f1 "$d/sha")"; }
    check_hash
    start=$(date +%s%N)
    rc=0
    bash "$drill/capture.sh" "$root" "$elf" "$d/tests" > "$d/capture.out" 2> "$d/capture.err" || rc=$?
    echo "$rc" > "$d/capture.exit"
    echo "$(( $(date +%s%N) - start ))" > "$d/capture_ns"
    if ((rc)); then cat "$d/capture.err" >&2; exit "$rc"; fi
    python3 -I -B "$drill/replay.py" "$root" --local "$d/tests" | tee "$d/replay.txt"
    check_hash
)

a=${roots[0]} b=${roots[1]} c=${roots[2]}
build a "$a"
build b "$b"
mkdir "$lab/runs/b/original"
mv "$b/protocol_rust/target" "$lab/runs/b/original/target"
check_build a "$a" "$a/protocol_rust/target"
check_build b "$b" "$lab/runs/b/original/target"
build b2 "$b" "${shared[@]}"
cmp "$a/protocol_rust/target/release/spiral-lab" "$b/protocol_rust/target/release/spiral-lab"
build c "$c" "${shared[@]}"
check_build b2 "$b" "$b/protocol_rust/target"
check_build c "$c" "$c/protocol_rust/target"
cmp "$a/protocol_rust/target/release/spiral-lab" "$c/protocol_rust/target/release/spiral-lab"
