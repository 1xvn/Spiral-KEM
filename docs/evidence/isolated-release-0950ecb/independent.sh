#!/usr/bin/env bash
# Reproduce the two independent builds and the existing disposable-key regression suites.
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
unset RUSTFLAGS
build() (
    label=$1 root=$2
    shift 2
    export CFLAGS="-fmacro-prefix-map=$root=/spiral-src"
    d="$lab/runs/$label"
    mkdir "$d"
    git -C "$repo" worktree add -q --detach "$root" "$pin"
    cd "$root"
    git rev-parse HEAD HEAD^{tree} > "$d/source"
    [[ $(git rev-parse HEAD) == "$pin" && ! -e protocol_rust/target ]]
    test -z "$(git status --porcelain)"
    echo "$lock  protocol_rust/Cargo.lock" | sha256sum -c -
    patches=$root/protocol_rust/target/patches
    mkdir -p "$patches"
    git archive "$pin:third_party/rustcrypto" | tar -xf - -C "$patches"
    diff -qr third_party/rustcrypto "$patches"
    for crate in digest hmac hkdf ed25519-dalek curve25519-dalek; do
        set -- "$@" --config "patch.crates-io.$crate.path=\"$patches/$crate\""
    done
    rc=0
    start=$(date +%s%N)
    timeout -k 5s 600s strace -qq -f -s 1000000 -e trace=execve -o "$d/execve" \
        rustup run 1.99.1 cargo build --release --locked -j 2 \
        --manifest-path protocol_rust/Cargo.toml --target-dir protocol_rust/target \
        --bin spiral-lab --example tls_control "$@" > "$d/out" 2> "$d/err" || rc=$?
    echo "$(( $(date +%s%N) - start ))" > "$d/time_ns"
    echo "$rc" > "$d/exit"
    if ((rc)); then tail -n 15 "$d/err" >&2; exit "$rc"; fi
    diff -qr third_party/rustcrypto "$patches"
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

a=$lab/src-a
c=$lab/third-checkout
build a "$a"
check_build a "$a" "$a/protocol_rust/target"
build c "$c"
check_build c "$c" "$c/protocol_rust/target"
cmp "$a/protocol_rust/target/release/spiral-lab" "$c/protocol_rust/target/release/spiral-lab"
