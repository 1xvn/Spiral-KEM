"""Fail closed on the records job's budget while preserving a public failure receipt."""
import argparse
from pathlib import Path
import subprocess
import sys

from evidence import atomic_json, require, sha, strict_json

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from protocol_rust.fuzzing.campaign import parse_feedback, run_budget, search_completed


def review(root, requested, receipt):
    manifest = strict_json((root / "SHA256.json").read_bytes())

    def read(name):
        raw = (root / name).read_bytes()
        digest = sha(raw)
        require(digest == manifest[name], "changed evidence")
        receipt["evidence_sha256"][name] = digest
        return raw

    report = strict_json(read("result.json"))
    require(report["suite"] == "records" and report["commit"] == receipt["commit"]
            and report["sources_match_head"] is True and report["sources_unchanged_during_run"] is True
            and report["coverage"]["status"] == "verified", "wrong source or coverage")
    [entry] = report["targets"]
    require(entry["name"] == "record" and not entry["artifacts"], "unexpected target or artifacts")
    [engine] = [c for c in report["commands"] if c["name"] == "record/engine"]
    require(100 <= requested <= 10000000 and report["requested_runs_per_target"] == requested
            and [arg for arg in engine["argv"] if arg.startswith("-runs=")] == [f"-runs={requested}"],
            "wrong run request")
    log = read("record/engine.log").decode()
    rc = entry["engine_exit"]
    require(type(rc) is int and -255 <= rc <= 255, "invalid engine exit")
    receipt["engine_exit"] = rc
    metrics = parse_feedback(log)
    require(search_completed(rc, log, metrics) and entry["feedback"] == metrics, "incomplete engine evidence")
    budget = run_budget(requested, metrics)
    require(entry["run_budget"] == budget, "inconsistent budget")
    receipt["run_budget"] = budget

    diff = entry["differential"]
    accepted, rejected = diff["accepted_checked"], diff["rejected_checked"]
    require(diff["status"] == "passed" and diff["mismatches"] == []
            and all(type(x) is int and x > 0 for x in (accepted, rejected))
            and accepted + rejected == diff["checked_files"] == diff["expected_files"]
            == entry["final_corpus_files"], "incomplete replay")
    receipt["differential_status"] = "passed"
    if budget["status"] == "exceeded":
        return "budget_exceeded"
    seconds = report["seconds_per_target"]
    elapsed = entry["engine_elapsed_seconds"]
    require(type(seconds) is int and 1 <= seconds <= 3600 and engine["timeout_seconds"] == seconds
            and type(elapsed) in (int, float) and 0 < elapsed <= seconds
            and [a for a in engine["argv"] if a.startswith("-max_total_time=")] == [f"-max_total_time={seconds}"]
            and [a for a in engine["argv"] if a.startswith("-reload=")] == ["-reload=0"],
            "unverified record engine limits")
    require(report["status"] == entry["status"] == "passed", "campaign failed")
    return "passed"


def publish(outcome, root, destination, requested):
    destination.mkdir(mode=0o700, parents=True, exist_ok=False)
    receipt = {"schema": 1, "workflow": "rust-records", "outcome": "failure",
               "commit": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
               "evidence_sha256": {}, "engine_exit": None, "run_budget": None,
               "differential_status": "unconfirmed", "classification": "incomplete_or_tool_error"}
    try:
        classification = review(root, requested, receipt)
    except (OSError, KeyError, TypeError, ValueError, AttributeError):
        # Never copy raw logs, commands, arbitrary field names or exceptions.
        classification = "incomplete_or_tool_error"
    if classification == "passed":
        if outcome == "success":
            receipt["outcome"] = "success"
        else:
            classification = "job_failed"
    receipt["classification"] = classification
    atomic_json(destination / "receipt.json", receipt)
    print("Rust record verdict:", classification)
    return 0 if receipt["outcome"] == "success" else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("outcome")
    parser.add_argument("root", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--runs", type=int, required=True)
    args = parser.parse_args()
    raise SystemExit(publish(args.outcome, args.root, args.destination, args.runs))
