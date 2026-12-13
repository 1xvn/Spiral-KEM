"""Single bounded, positive-fixture record counter control. Never a CI campaign."""
from collections import Counter
import json
from pathlib import Path
import platform
import re
import subprocess
import sys
import time

from . import campaign, coverage_evidence, record_inputs

ROOT = campaign.ROOT
SEEDS = {
    "A": bytes.fromhex("00000003170d0200000001010000"),
    "B": bytes.fromhex("00010003170d0200000001010000"),
    "C": bytes.fromhex("000000012a01020000000100000002010000"),
}
STEPS = {"E": 0, "A": 3, "B": 3, "C": 4}
RUNS = 12
SECONDS = 10


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def read_engine(text, code):
    metrics = campaign.parse_feedback(text)
    require(campaign.search_completed(code, text, metrics), "incomplete engine")
    require(metrics["executed"] == RUNS and metrics["initialization_executed"] == 4,
            "unexpected engine totals")
    counts = Counter()
    initial = []
    phase = "retry"
    source = destination = None
    # Validate the order as well as the counts. A retry cannot consume a callback.
    for line in text.splitlines():
        if re.match(r"^#\d+\s+(INITED|DONE)\b", line):
            counts[line.split()[1]] += 1
        if not line.startswith("CONTROL "):
            continue
        require(not counts["DONE"], "late counter")
        _, kind, number, *args = line.split()
        if kind == "callback":
            name, steps = args
            counts[kind] += 1
            require(int(number) == counts[kind] and int(steps) == STEPS.get(name), "callback")
            counts["live_commands"] += int(steps)
            if not counts["INITED"]:
                initial.append(name)
                counts["initial_commands"] += int(steps)
            else:
                require(phase == "callback" and name == destination, "missing or wrong change")
                phase = "retry"
        else:
            require(counts["INITED"] == 1 and kind == phase, "mutator phase")
            counts["attempts"] += 1
            require(int(number) == counts["attempts"], "attempt sequence")
            counts[kind] += 1
            if kind == "retry":
                [source] = args
                require(source in SEEDS, "retry input")
                phase = "applied"
            else:
                before, destination = args
                require(before == source and destination == ("B" if source == "A" else "A"),
                        "unexpected substitution")
                phase = "callback"
    require(phase == "retry", "unfinished substitution")
    require(initial[:1] == ["E"] and sorted(initial[1:]) == sorted(SEEDS), "seed callbacks")
    require(counts == Counter(INITED=1, DONE=1, callback=12, initial_commands=10,
                              live_commands=34, attempts=16, retry=8, applied=8), "incomplete control")
    return {"feedback": metrics, "run_budget": campaign.run_budget(RUNS, metrics),
            "counts": dict(counts)}


def check_replay(text, paths):
    rows = [campaign.decode_row(line) for line in text.splitlines()]
    steps = 0
    for row, path in zip(rows, paths, strict=True):
        expected = record_inputs.expected("record", SEEDS[path.name])
        require(expected["accepted"] and campaign.matches_reference(row, path, expected),
                "independent replay mismatch")
        steps += len(row["result"]["steps"])
    require(len(rows) == 3 and steps == 10, "replay totals")
    return {"files": len(rows), "commands": steps}


def run(toolchain, out, report):
    require(__debug__ and Path.cwd() == ROOT, "run at the repository root without -O")
    require(set(SEEDS.values()) <= set(record_inputs.seeds()["record"]), "fixture drift")
    trace = out / "rustc-invocations.jsonl"
    env = campaign.build_environment(toolchain, trace)
    env.pop("RUST_LIBFUZZER_DEBUG_PATH", None)
    report["rustflags"] = env["RUSTFLAGS"]
    report["commit"] = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    report["platform"] = platform.platform()
    report["limits"] = {"callbacks": RUNS, "engine_seconds": SECONDS, "replay_seconds": SECONDS}
    report["python"] = platform.python_version()
    sources = campaign.source_names()
    report["sources"] = {p: campaign.digest(ROOT / p) for p in sources}
    subprocess.run(["git", "ls-files", "--error-unmatch", "--", *sources],
                   stdout=subprocess.DEVNULL, check=True)
    subprocess.run(["git", "diff", "--exit-code", "HEAD", "--", *sources], check=True)

    def execute(name, args, limit):
        command = dict(argv=list(map(str, args)), timeout=limit, exit=None)
        report["commands"][name] = command
        log = out / (name + ".log")
        with log.open("wb") as stream:
            start = time.monotonic()
            try:
                command["exit"] = subprocess.run(command["argv"], env=env, stdout=stream,
                                                  stderr=subprocess.STDOUT, timeout=limit).returncode
            finally:
                command["seconds"] = time.monotonic() - start
        text = log.read_text()
        require(command["seconds"] <= limit and campaign.clean_exit(command["exit"], text), name)
        return text

    host = platform.machine() + "-unknown-linux-gnu"
    version = execute("rustc", [env["RUSTC"], "-Vv"], 10)
    require(campaign.RUSTC_COMMIT in version and "host: " + host in version, "wrong rustc")
    cargo = toolchain / "bin/cargo"
    require("1.101.0-nightly" in execute("cargo", [cargo, "-V"], 10), "wrong cargo")
    build = out / "build"
    execute("build", [cargo, "build", "--locked", "--manifest-path", "protocol_rust/fuzz/Cargo.toml",
                      "--release", "--target", host, "--target-dir", build, "-j", "2",
                      "--features", "record-count-control", "--bin", "record_target", "--bin",
                      "record_replay"], 420)
    binaries = {k: build / host / "release" / k for k in ("record_target", "record_replay")}
    audit = out / "coverage"
    audit.mkdir()
    evidence = coverage_evidence.verify(build, trace, binaries, audit, suite="records")
    require(evidence["status"] == "verified", "missing instrumentation")
    (out / "coverage.json").write_text(json.dumps(evidence, indent=2) + "\n")
    report["binary_sha256"] = {k: campaign.digest(v) for k, v in binaries.items()}
    corpus = out / "corpus"
    corpus.mkdir()
    for label, data in SEEDS.items():
        (corpus / label).write_bytes(data)
    text = execute("engine", [binaries["record_target"], corpus, f"-runs={RUNS}",
                    f"-max_total_time={SECONDS}", "-seed=20261107", "-max_len=258", "-timeout=5",
                    "-rss_limit_mb=1536", "-print_final_stats=1", "-reload=0", "-keep_seed=1",
                    "-mutate_depth=1", f"-artifact_prefix={out}/"], SECONDS)
    report["engine"] = read_engine(text, report["commands"]["engine"]["exit"])
    paths = sorted(corpus.iterdir())
    require({p.name: p.read_bytes() for p in paths} == SEEDS, "corpus changed")
    replay = execute("replay", [binaries["record_replay"], "record", *paths], SECONDS)
    report["replay"] = check_replay(replay, paths)
    require(all(campaign.digest(ROOT / p) == h for p, h in report["sources"].items()), "source drift")
    report["status"] = "passed"


if __name__ == "__main__":
    tools, dest = (Path(p).resolve() for p in sys.argv[1:])
    dest.mkdir()
    result = {"status": "failed", "commands": {}}
    try:
        run(tools, dest, result)
    finally:
        campaign.write_report(dest, result)
