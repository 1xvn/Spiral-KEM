"""Offline, one-shot accounting with the pinned default record mutator."""
from collections import Counter
import json
from pathlib import Path
import platform
import re
import subprocess
import sys
import tarfile
import time

from . import campaign, coverage_evidence, record_inputs
from .record_control import SEEDS, require

RUNS = 2000
SECONDS = 10
PACKAGE = "libfuzzer-sys-0.4.10"
CHECKSUM = "5037190e1f70cbeef565bd267599242926f724d3b8a9f510fd7e0b540cfa4404"
CONTROL = Path("protocol_rust/fuzzing/dispatcher_control.cpp")
FEATURE = "record-live-count"


def insert(path, anchor, line):
    text = path.read_text()
    require(text.count(anchor) == 1, anchor)
    path.write_text(text.replace(anchor, line + "\n" + anchor))


def prepare_engine(package, build, execute):
    # Only the private copy is edited. Keep the pinned dispatcher and RNG.
    require(campaign.digest(package) == CHECKSUM, "libfuzzer-sys package mismatch")
    with tarfile.open(package) as archive:
        archive.extractall(build, filter="data")
    src = build / PACKAGE / "libfuzzer"
    cpp = src / "FuzzerMutate.cpp"
    insert(cpp, "  // Some mutations may fail", "  size_t Calls = 0;")
    insert(cpp, "    size_t NewSize = (this->*(M.Fn))", "    ++Calls;")
    insert(cpp, "      CurrentMutatorSequence.push_back(M);",
           r'      Printf("DISPATCH %zu success\n", Calls);')
    insert(cpp, "  return 1;   // Fallback",
           r'  Printf("DISPATCH %zu fallback\n", Calls);')
    insert(src / "FuzzerCorpus.h", "    for (size_t i = 0; i < Inputs.size(); i++) {\n      const auto &II = *Inputs[i];",
           r'    Printf("SLOTS %zu\n", Inputs.size());')
    flags = ["g++", "-std=c++17", "-O1", "-g", "-fno-omit-frame-pointer"]
    execute("compile", [*flags, "-c", *sorted(src.glob("*.cpp"))], 240, cwd=build)
    lib = build / "libfuzzer.a"
    execute("archive", ["ar", "rcs", lib, *sorted(build.glob("*.o"))], 30)
    unit = build / "control"
    execute("link-control", [*flags, "-no-pie", "-fsanitize=address", "-I", src, CONTROL, lib, "-o", unit], 30)
    log = execute("dispatcher-control", [unit], 10)
    require([s for s in log.splitlines() if s.startswith("DISPATCH")] ==
            ["DISPATCH 2 success", "DISPATCH 100 fallback"], "dispatcher control")
    return lib


def read_engine(log, code, requested=RUNS):
    fb = campaign.parse_feedback(log)
    require(campaign.search_completed(code, log, fb), "engine did not complete")
    require(fb["executed"] == requested, "incomplete run or over budget")
    require("LLVMFuzzerCustom" not in log, "unexpected custom mutator")
    counts = Counter()
    phase = "initial"
    slots = None
    runs = []
    pending = False
    for line in log.splitlines():
        if re.match(r"^#\d+\s+INITED\b", line):
            require(counts["initial"] == fb["initialization_executed"], "initialization")
            phase = "later"
        elif re.match(r"^#\d+\s+DONE\b", line):
            require(not pending, "no callback for final dispatch")
            phase = "done"
        elif line.startswith("LIVE"):
            _, index, size, steps = line.split()
            require(phase != "done" and int(index) == counts["callbacks"] + 1, "callback order")
            require(0 <= int(size) <= 258 and int(steps) == max(0, int(size)-2)//4, "step count")
            counts["callbacks"] += 1
            counts[phase] += 1
            counts[phase + "_steps"] += int(steps)
            pending = False
        elif line.startswith("DISPATCH"):
            _, calls, outcome = line.split()
            require(phase == "later" and not pending, "dispatch order")
            require(1 <= int(calls) <= 100 and
                    (outcome == "success" or (outcome == "fallback" and int(calls) == 100)),
                    "invalid dispatch")
            counts["attempts"] += int(calls)
            counts[outcome] += 1
            pending = True
        elif line.startswith("SLOTS"):
            require(phase == "done" and slots is None, "corpus header")
            slots = int(line.split()[1])
        elif " runs:" in line:
            match = re.fullmatch(r"\s*\[\s*(\d+) [0-9a-f]{40}\] sz:\s*\d+ runs:\s*(\d+)"
                                 r" succ:\s*\d+ focus: [01]", line)
            require(slots is not None and match and int(match[1]) == len(runs), "corpus row")
            runs.append(int(match[2]))
    require(len(runs) == slots and counts["callbacks"] == requested, "incomplete trace")
    applied = counts["success"] + counts["fallback"]
    require(0 < applied == sum(runs) <= counts["later"], "corpus runs disagree")
    return dict(feedback=fb, budget=campaign.run_budget(requested, fb),
                initialization_callbacks=counts["initial"], later_callbacks=counts["later"],
                initialization_steps=counts["initial_steps"], later_steps=counts["later_steps"],
                live_steps=counts["initial_steps"] + counts["later_steps"],
                attempts=counts["attempts"], successful_calls=counts["success"],
                failed_calls=counts["attempts"] - counts["success"],
                retries=counts["attempts"] - applied, fallbacks=counts["fallback"],
                applied=applied, corpus_slots=slots, corpus_runs=sum(runs))


def read_replay(log, paths):
    rows = [campaign.decode_row(s) for s in log.splitlines()]
    require(len(rows) == len(paths) > 0, "missing replay")
    steps = 0
    for row, path in zip(rows, paths, strict=True):
        expected = record_inputs.expected("record", path.read_bytes())
        require(campaign.matches_reference(row, path, expected), "independent replay mismatch")
        steps += len(row["result"]["steps"])
    return dict(files=len(rows), replay_steps=steps)


def run(toolchain, package, out, report):
    require(Path.cwd() == campaign.ROOT, "run from repository root")
    require(set(SEEDS.values()) <= set(record_inputs.seeds()["record"]), "seed mismatch")
    sources = campaign.source_names() + [str(CONTROL)]
    subprocess.run(["git", "ls-files", "--error-unmatch", "--", *sources],
                   stdout=subprocess.DEVNULL, check=True)
    subprocess.run(["git", "diff", "--exit-code", "HEAD", "--", *sources], check=True)
    report.update(commit=subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
                  platform=platform.platform(), python=platform.python_version(),
                  limits=dict(callbacks=RUNS, engine_seconds=SECONDS, replay_seconds=SECONDS),
                  sources={p: campaign.digest(Path(p)) for p in sources}, package_sha256=CHECKSUM)
    trace = out / "rustc-invocations.jsonl"
    env = campaign.build_environment(toolchain, trace)
    env.pop("RUST_LIBFUZZER_DEBUG_PATH", None)
    report["rustflags"] = env["RUSTFLAGS"]

    def execute(name, args, limit, cwd=campaign.ROOT, environment=env):
        item = dict(argv=list(map(str, args)), cwd=str(cwd), timeout=limit, exit=None)
        report["commands"][name] = item
        path = out / (name + ".log")
        with path.open("wb") as log:
            start = time.monotonic()
            try:
                item["exit"] = subprocess.run(item["argv"], cwd=cwd, env=environment,
                                              stdout=log, stderr=subprocess.STDOUT,
                                              timeout=limit).returncode
            finally:
                item["seconds"] = time.monotonic() - start
        text = path.read_text()
        require(item["seconds"] <= limit and campaign.clean_exit(item["exit"], text), name)
        return text

    build = out / "build"
    build.mkdir()
    host = platform.machine() + "-unknown-linux-gnu"
    version = execute("rustc", [env["RUSTC"], "-Vv"], 10)
    require(campaign.RUSTC_COMMIT in version and "host: " + host in version, "wrong rustc")
    cargo = toolchain / "bin/cargo"
    require("1.101.0-nightly" in execute("cargo", [cargo, "-V"], 10), "wrong cargo")
    execute("compiler", ["g++", "--version"], 10)
    lib = prepare_engine(package, build, execute)
    env["CUSTOM_LIBFUZZER_PATH"] = str(lib)
    common = ["--locked", "--manifest-path", "protocol_rust/fuzz/Cargo.toml",
              "--features", FEATURE, "--target", host, "-j", "2", "--bin", "record_replay"]
    control = execute("step-control", [cargo, "test", *common, "--target-dir", build / "unit",
                      "--", "--nocapture", "--test-threads=1"], 420,
                      environment=campaign.model_test_environment(env))
    require(campaign.model_tests_completed(control) and "0 failed; 0 ignored" in control
            and re.findall(r"LIVE (\d+ \d+ \d+)", control) ==
            ["1 0 0", "2 14 3", "3 14 3", "4 18 4"], "step control")
    target = build / "target"
    execute("build", [cargo, "build", *common, "--target-dir", target,
                      "--release", "--bin", "record_target"], 420)
    binaries = {k: target / host / "release" / k for k in ("record_target", "record_replay")}
    audit = out / "coverage"
    audit.mkdir()
    evidence = coverage_evidence.verify(target, trace, binaries, audit, suite="records")
    require(evidence["status"] == "verified", "missing instrumentation")
    (out / "coverage.json").write_text(json.dumps(evidence, indent=2) + "\n")
    binaries["libfuzzer.a"] = lib
    report["binary_sha256"] = {k: campaign.digest(v) for k, v in binaries.items()}
    corpus = out / "corpus"
    corpus.mkdir()
    for label, data in SEEDS.items():
        (corpus / label).write_bytes(data)
    report["initial"] = {label: campaign.digest(corpus / label) for label in SEEDS}
    print("Fixed controls and coverage audit passed. Starting one bounded run.", flush=True)
    text = execute("engine", [binaries["record_target"], corpus, f"-runs={RUNS}",
                   f"-max_total_time={SECONDS}", "-seed=20261107", "-max_len=258", "-timeout=5",
                   "-rss_limit_mb=1536", "-print_final_stats=1", "-reload=0",
                   "-print_corpus_stats=1", f"-artifact_prefix={out}/"], SECONDS)
    report["engine"] = read_engine(text, report["commands"]["engine"]["exit"])
    paths = sorted(corpus.iterdir())
    replay = execute("replay", [binaries["record_replay"], "record", *paths], SECONDS)
    report["replay"] = read_replay(replay, paths)
    require(all(campaign.digest(v) == report["binary_sha256"][k] for k, v in binaries.items()),
            "binary changed")
    require(all(campaign.digest(Path(p)) == h for p, h in report["sources"].items()), "source drift")
    report["status"] = "passed"


if __name__ == "__main__":
    tools, crate, dest = (Path(p).resolve() for p in sys.argv[1:])
    dest.mkdir()
    result = {"status": "failed", "commands": {}}
    try:
        run(tools, crate, dest, result)
    finally:
        campaign.write_report(dest, result)
