"""One pinned snapshot. Read the seven archives in memory, never run archived commands."""
from collections import Counter
import json
from pathlib import Path
import re
import sys
import time
from unittest.mock import patch
import zipfile

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent), str(HERE.parents[4])]
import readback
from readback import require, sha
from fuzzing import targets

MAIN = "066c13861f2433a1781294da4dfa2cba7300a100"


def replay_python(files, report, ledger):
    # Count commands as they are consumed, including commands on closed states.
    counts = Counter()
    original = targets._commands

    def counted(data):
        for command in original(data):
            counts[command[0]] += 1
            yield command

    completed = Counter()
    start = time.monotonic()
    with ledger.open("x") as log, patch.object(targets, "_commands", counted):
        for name in readback.TARGETS["py"]:
            for path, data in sorted(files.items()):
                if not path.startswith(name + "/corpus/"):
                    continue
                require(len(data) <= 20000, "oversized replay input")
                before = counts.total()
                targets.TARGETS[name](data)
                completed[name] += 1
                print(name, sha(data), counts.total() - before, file=log)
            require(completed[name] == report[name]["saved"] > 0, name)
    return dict(completed=completed, records_commands=counts.total(), opcodes=counts,
                ledger_sha256=sha(ledger.read_bytes()), elapsed_seconds=time.monotonic() - start)


def main(folder, ledger):
    require(__debug__, "optimized Python disables checks")
    readback.COMMIT = MAIN  # Reuse the #57 reader in this process only.
    reports, bundles = {}, {}
    for line in (HERE / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split()
        path = folder / name
        if name == "receipt.zip":
            require(sha(path.read_bytes()) == digest, name)
            with zipfile.ZipFile(path) as z:
                require(z.namelist() == ["receipt.json"], name)
                receipt = json.loads(z.read("receipt.json"))
        else:
            bundles[path.stem] = readback.archive(path, digest)
            reports[path.stem] = readback.read(path.stem, bundles[path.stem])
    require(set(reports) == set(readback.TARGETS) | {"life", "func"}, "missing archives")
    for kind, names in readback.TARGETS.items():
        files = bundles[kind]
        result = json.loads(files["result.json"])
        entries = [result] if kind == "c" else result["targets"]
        for name, entry in zip(names, entries, strict=True):
            metrics = reports[kind][name]
            require(metrics["requested"] == 2000 and metrics["executed"] <= 2000, "run budget")
            require(not entry["artifacts"] and entry["feedback"]["final_cov"] > 0, "engine evidence")
            if kind == "py":
                meta = json.loads(files[name + "/instrumentation.json"])
                require(len(meta["instrumented_runtime_functions"]) == entry["instrumentation_count"]
                        and not meta["harness_oracle_instrumented"], "runtime trace")
            elif kind == "c":
                [build] = [c for c in result["commands"] if c["name"] == "compile-runtime"]
                require("-fsanitize=fuzzer-no-link,address,undefined" in build["argv"]
                        and re.search(rb"[1-9]\d* inline 8-bit counters", files["engine.log"]), "C coverage")
    records = bundles["rec"]
    result = json.loads(records["result.json"])
    [entry] = result["targets"]
    require(receipt["commit"] == MAIN and receipt["workflow"] == "rust-records"
            and receipt["outcome"] == "success" and receipt["classification"] == "passed"
            and receipt["engine_exit"] == entry["engine_exit"] == 0
            and receipt["differential_status"] == entry["differential"]["status"] == "passed"
            and receipt["run_budget"] == entry["run_budget"] == {
                "requested": 2000, "observed": reports["rec"]["record"]["executed"],
                "excess": 0, "status": "within_request"}
            and receipt["evidence_sha256"] == {k: sha(records[k]) for k in ("result.json", "record/engine.log")},
            "receipt mismatch")
    [cmd] = [c for c in result["commands"] if c["name"] == "record/engine"]
    require(0 < entry["engine_elapsed_seconds"] <= result["seconds_per_target"] == cmd["timeout_seconds"] == 10
            and {"-reload=0", "-max_total_time=10"} <= set(cmd["argv"]), "record limits")
    reports["rec"]["engine_elapsed_seconds"] = entry["engine_elapsed_seconds"]
    local = replay_python(bundles["py"], reports["py"], ledger)
    print(json.dumps(dict(main=MAIN, ci=reports, receipt=receipt, local_replay=local), indent=2))


if __name__ == "__main__":
    main(*map(Path, sys.argv[1:]))
