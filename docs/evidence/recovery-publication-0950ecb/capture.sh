#!/usr/bin/env bash
# Run only the candidate's documented Linux recovery procedure, with disposable keys.
set -euo pipefail
umask 077
[[ $# == 3 && $EUID != 0 ]] || { echo 'Usage (non-root): bash capture.sh CHECKOUT RELEASE_ELF NEW_OUTPUT' >&2; exit 2; }
src=$(realpath -e -- "$1")
binary=$(realpath -e -- "$2")
out=$(realpath -m -- "$3")
[[ -x "$binary" && -f "$binary" && "$out" != "$src"/* ]]
pin=0950ecb629a9da413b40e06450a16a626f4ead3c
cd "$src"
[[ $(git rev-parse HEAD) == "$pin" && -z $(git status --porcelain) ]]
mkdir -m 700 -- "$out"
export LC_ALL=C PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1
unset PYTHONPATH PYTHONHOME
export REAL_STRACE=$(type -P strace)
[[ -x "$REAL_STRACE" ]]
tmp=$(mktemp -d /tmp/spiral-publication.XXXXXXXX)
trap 'rm -rf -- "$tmp"' EXIT
mkdir "$tmp/fixtures" "$tmp/tools"
export TMPDIR="$tmp/fixtures"
digest() { sha256sum < "$1" | cut -d' ' -f1; }
elf=$(digest "$binary")
{
  git rev-parse HEAD HEAD^{tree}
  echo "$elf  spiral-lab"
  sha256sum protocol_rust/{Cargo.lock,key_ops_tests.py,key_recovery_tests.py,recovery_publication_drill.py}
  uname -srm
  python3 --version
  "$REAL_STRACE" --version | sed -n '1p'
  stat -f -c 'filesystem=%T' "$tmp"
  echo "euid=$EUID"
} > "$out/environment.txt"

# The drill deletes its temporary trace on exit. Forward its exact arguments,
# streams and exit code, saving only the trace and the expected failure report.
cat > "$tmp/tools/strace" <<'WRAPPER'
#!/usr/bin/env bash
set -euo pipefail
set -C
[[ "$1 $2 $3 $4 $5 $6 $7" == '-qq -yy -e trace=fsync -e inject=fsync:error=EIO:when=2 -o' ]]
[[ "$8" == "$TMPDIR"/spiral-key-ops-*/fsync.log && "$9" == "$EXPECTED_BINARY" && "${10}" == auth-restore ]]
rc=0
"$REAL_STRACE" "$@" > "$TRACE_DIR/restore.stdout" 2> "$TRACE_DIR/restore.stderr" || rc=$?
echo "$rc" > "$TRACE_DIR/restore.exit"
cat "$8" > "$TRACE_DIR/fsync.log"
cat "$TRACE_DIR/restore.stdout"
cat "$TRACE_DIR/restore.stderr" >&2
exit "$rc"
WRAPPER
chmod 700 "$tmp/tools/strace"

run_test() {
  local name=$1 seconds=$2 script=$3 rc=0 before after
  shift 3
  before=$(digest "$binary")
  [[ "$before" == "$elf" ]]
  timeout -k 5s "$seconds" python3 -B "protocol_rust/$script" --binary "$binary" "$@" \
    > "$out/$name.stdout" 2> "$out/$name.stderr" || rc=$?
  after=$(digest "$binary")
  printf '%s %s %s %s %s\n' "$script" "$seconds" "$rc" "$before" "$after" >> "$out/runs.txt"
  (( rc == 0 )) || exit "$rc"
  [[ "$after" == "$elf" && -z $(ls -A "$TMPDIR") ]]
}
run_test operations 120 key_ops_tests.py --json "$out/operations.json"
run_test recovery 180 key_recovery_tests.py --json "$out/recovery.json"
export EXPECTED_BINARY="$binary" TRACE_DIR="$out"
PATH="$tmp/tools:$PATH" run_test drill 60 recovery_publication_drill.py
[[ $(git rev-parse HEAD) == "$pin" && -z $(git status --porcelain) ]]
cd "$out"
# Keep repeated source inventories compressed. All four streams are verbatim.
tar --owner=0 --group=0 --numeric-owner --mtime=@0 -czf reports.tar.gz \
  operations.json operations.stdout recovery.json recovery.stdout
sha256sum environment.txt runs.txt reports.tar.gz operations.stderr recovery.stderr \
  drill.stdout drill.stderr fsync.log restore.exit restore.stdout restore.stderr > SHA256SUMS
