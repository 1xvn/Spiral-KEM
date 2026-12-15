"""Read the three saved operator packages with the pinned checkout. No network or probes."""
from copy import deepcopy
import json
from pathlib import Path
import tarfile
import tempfile

import clock_observation
import load_campaign as campaign
import load_readback
import short_operations as operator

HERE = Path(__file__).resolve().parent
PLAN = campaign.strict_json((HERE / "budget.json").read_bytes())
SOURCE = campaign.source_snapshot()


def require(condition, what):
    if not condition:
        raise ValueError(what)


def unpack(name, case, root):
    """Only write the expected regular files to an empty temporary directory."""
    files = {"summary.json", "SHA256.json", f"{case}/campaign.tar.gz",
             f"{case}/console.log", f"{case}/operator-result.json"}
    files.update(f"{case}/campaign/{f}" for f in (
        "clocks.jsonl", "probe.stdout.jsonl", "probe.stderr.log", "resources.jsonl",
        "source-before.json", "source-after.json", "result.json", "SHA256.json"))
    with tarfile.open(HERE / f"{name}.tar.gz", "r:gz") as archive:
        members = archive.getmembers()
        require(len(members) == len(files) and
                {m.name for m in members} == {"operator/" + f for f in files},
                "operator inventory")
        for member in members:
            require(member.isfile() and member.size <= 2**20, "unexpected member")
            path = root / member.name.removeprefix("operator/")
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_bytes(archive.extractfile(member).read())
    hashes = {f: campaign.sha(root / f) for f in files - {"SHA256.json"}}
    require(hashes == read(root / "SHA256.json"), "operator hashes")
    require(operator.evidence_valid(root / case / "campaign"), "collector inventory or hashes")


def read(path):
    return campaign.strict_json(path.read_bytes())


def rows(path):
    data = path.read_bytes()
    require(data.endswith(b"\n"), "missing or truncated trace")
    return [campaign.strict_json(line) for line in data.splitlines()]


def replay(name, spec, root):
    case = spec["case"]
    normal = case == "clock"
    unpack(name, case, root)
    folder = root / case
    raw = folder / "campaign"
    archive = folder / "campaign.tar.gz"
    summary = read(root / "summary.json")
    op = read(folder / "operator-result.json")
    result = read(raw / "result.json")
    receipt = read(HERE / "receipts.json")[name]
    require(receipt["case"] == name and receipt["load_readback_exit"] == (0 if normal else 1)
            and receipt["operator_exit"] == 0 and receipt["source"] == SOURCE["git_head"]
            and receipt["dirty"] is False and receipt["plan_sha256"] == campaign.sha(HERE / "budget.json")
            and 0 < receipt["wall_seconds"] <= spec["including_wrapper_s"], "execution receipt")
    require(read(raw / "source-before.json") == read(raw / "source-after.json") == SOURCE
            and result["binary_sha256"] == result["binary_sha256_after"] == PLAN["binary_sha256"]
            == receipt["sha_before"] == receipt["sha_after"], "provenance")
    require(summary["cases"] == [op] and op["case"] == case and op["platform"] == "local"
            and summary["status"] == op["status"] == "passed"
            and summary["runner_sha256"] == op["runner_sha256"] == campaign.sha(Path(operator.__file__))
            and op["collector_status"] == result["status"]
            and op["collector_failure"] == result.get("failure")
            and operator.verdict(case, op["collector_exit_code"], result, op["checks"])
            and op["no_matching_probe_after_cleanup"] is True, "operator verdict")
    events = rows(raw / "probe.stdout.jsonl")
    samples = [e for e in events if e["event"] == "sample"]
    clocks = rows(raw / "clocks.jsonl")
    resources = rows(raw / "resources.jsonl")
    require(result["events"] == [e for e in events if e["event"] != "sample"]
            and not result["summary_events_truncated"] and not (raw / "probe.stderr.log").read_bytes(),
            "raw events or stderr")
    limits = events[0]["production_limits"]
    require((limits["active"], limits["pending"], limits["per_ip"]) ==
            (PLAN["active_max"], PLAN["pending_max"], PLAN["per_ip_max"]), "admission limits")
    require(result["requested_duration_seconds"] == spec["traffic_target_s"] == events[0]["duration_seconds"]
            and result["echo_progress_watchdog_seconds"] == PLAN["no_progress_seconds"]
            and result["probe_event_watchdog_seconds"] == PLAN["no_heartbeat_seconds"]
            and result["rotation_setup_deadline_seconds"] == PLAN["setup_seconds"]
            and result["closing_deadline_seconds"] == PLAN["close_seconds"]
            and result["phase_watchdog_grace_seconds"] == PLAN["collector_phase_grace_seconds"]
            and result["credentials_published"] is False and result["probe_command"][2] == "<private-fixture-dir>"
            and result["environment_label"] == "local" and result["architecture"] == "x86_64"
            and result["requested_connections"] == events[0]["connections"] == PLAN["connections"]
            and result["payload_bytes"] == events[0]["payload_bytes"] == PLAN["payload_bytes"]
            and result["interval_ms"] == events[0]["interval_ms"] == PLAN["interval_ms"]
            and events[0]["workers"] == PLAN["workers"] and result["resource_limits"] == PLAN["guard"],
            "unexpected profile")
    soak, = [e for e in events if e["event"] == "soak_started"]
    require(soak["rotation_max_seconds"] == PLAN["epoch_traffic_target_max_s"]
            and soak["rotation_max_messages_per_connection"] == PLAN["messages_per_lane_per_epoch_max"],
            "rotation budget")
    require(0 < result["collector_monotonic_elapsed_seconds"] <= spec["collector_limit_s"]
            and 1 < len(samples) <= spec["probe_samples_max"]
            and 1 < len(clocks) <= spec["clock_records_max"]
            and 1 < len(resources) == result["resource_samples"] <= spec["resource_samples_max"],
            "deadline or sample limits")
    assessment = clock_observation.assess(clocks, clocks[0]["clock_source"], False, normal)
    require(assessment == result["clock_assessment"] == op["clock_assessment"]
            and assessment["issues"] == ([] if normal else ["incomplete_observation"]), "clocks")
    usage = campaign.ResourceSummary()
    for row in resources:
        require(not campaign.resource_violation(row, PLAN["guard"]), "sampled limit")
        usage.add(row)
    require(usage.report() == result["resources"] and all(
        0 < b["elapsed_seconds"] - a["elapsed_seconds"] <= 4 and
        all(a[k] <= b[k] for k in ("cpu_seconds", "minor_faults", "major_faults"))
        for a, b in zip(resources, resources[1:])), "resource trace or summary")
    if normal:
        require(load_readback.review_archive(archive) == result, "campaign readback")
        if name == "rotation":
            negative_controls(result, events, resources)
        final = result["probe_final"]
        require(op["classification"] == "functional_pass"
                and result["overall_watchdog_seconds"] == spec["collector_limit_s"]
                and spec["traffic_target_s"] <= final["traffic_epoch_elapsed_seconds"] <= spec["traffic_stop_s"]
                and final["completed_epochs"] == spec["epochs"]
                and final["authenticated_pairs_total"] == spec["authenticated_pair_ceiling"],
                "normal completion")
        for i in range(spec["epochs"]):
            live = [e for e in samples if e["completed_epochs"] == i and e["expected_established_connections"]]
            require(len(live) > 1 and live[-1]["total_messages"] > live[0]["total_messages"]
                    and live[-1]["echoed_bytes"] > live[0]["echoed_bytes"], "epoch progress")
    else:
        check_interruption(archive, result, op, events, samples)
    print(name, op["classification"], "collector", op["collector_exit_code"],
          "last_sample_echoes", samples[-1]["total_messages"], "resource_rows", len(resources),
          "campaign_sha256", campaign.sha(archive))


def check_interruption(archive, result, op, events, samples):
    require(op["classification"] == "expected_rejection" and result["probe_final"] is None
            and "probe_exit_code" not in result, "unexpected completion")
    # The interruption leaves no normal probe exit field. Join its PID to the wait status.
    pid = events[0]["pid"]
    signals = (HERE / "interrupt-wait.txt").read_text().splitlines()
    wrapper, collector = (int(line.split()[0]) for line in signals[:2])
    require(len(signals) == 7 and signals[0].endswith(f"kill({collector}, SIGINT) = 0")
            and signals[1].endswith(f"kill(-{pid}, SIGTERM) = 0")
            and signals[2].startswith(f"{pid} ") and signals[2].endswith("killed by SIGTERM +++")
            and f"wait4({pid}, " in signals[3] and "WTERMSIG(s) == SIGTERM" in signals[3]
            and f"wait4({collector}, " in signals[5] and "WEXITSTATUS(s) == 1" in signals[5]
            and signals[6].startswith(f"{wrapper} ") and signals[6].endswith("exited with 0 +++"),
            "signal and wait evidence")
    try:
        load_readback.review_archive(archive)
    except ValueError as error:
        require(str(error) == "collector failed or inputs changed", "unexpected failure reason")
    else:
        raise ValueError("interruption passed the normal reader")
    stages = ["start", "limit_case", "limit_case", "rotation_started", "rotation_ready",
              "limit_case", "soak_started", "traffic_started"]
    require([e["event"] for e in events if e["event"] != "rotation_progress"]
            == stages + ["sample"] * len(samples), "missing or extra interrupt phase")
    cases = [e for e in events if e["event"] == "limit_case"]
    require([e["id"] for e in cases] == [
        "per_ip_four_then_fifth_rejected_and_refill_recovered",
        "pending_32_then_33rd_rejected_idle_tls_timeout_and_recovery",
        "active_64_then_65th_rejected"] and all(e["status"] == "passed" and e["rejected"] == 1
                                                for e in cases), "admission witnesses")
    require((cases[0]["authenticated_pairs"], cases[1]["pending_peak"], cases[2]["active_peak"])
            == (5, 32, 64), "incomplete admission results")
    require(all(a["total_messages"] <= b["total_messages"] and a["echoed_bytes"] <= b["echoed_bytes"]
                and 0 < b["soak_elapsed_seconds"] - a["soak_elapsed_seconds"] <= PLAN["no_progress_seconds"]
                for a, b in zip(samples, samples[1:])), "interrupt sample sequence")
    require(samples[-1]["total_messages"] > samples[0]["total_messages"]
            and samples[-1]["echoed_bytes"] > samples[0]["echoed_bytes"]
            and all(abs(e["total_messages"] - e["echoed_bytes"] // PLAN["payload_bytes"]) <= 64
                    and e["echoed_bytes"] % PLAN["payload_bytes"] == 0 for e in samples)
            and all(e["active"] == e["expected_established_connections"] == 64
                    and e["pending"] == e["completed_epochs"] == 0
                    and e["authenticated_pairs_total"] == 70 and e["admission_rejected"] == 3
                    and e["kem"] == {"executed_jobs": 210, "live_keys": 0, "rejected_jobs": 0}
                    for e in samples), "missing pre-interruption traffic")


def negative_controls(result, events, resources):
    """Exercise the candidate's reader on in-memory copies of the rotation trace."""
    def lines(records):
        return ((json.dumps(row) + "\n").encode() for row in records)

    for change in ("rotation_ready", "traffic_started", "stalled", "final", "close", "gap", "fd"):
        r, trace, usage = deepcopy((result, events, resources))
        if change in ("rotation_ready", "traffic_started"):
            trace.remove(next(e for e in trace if e["event"] == change and e["completed_epochs"] == 1))
        elif change == "stalled":
            previous = next(e for e in reversed(trace) if e["event"] == "sample" and e["completed_epochs"] == 0)
            for e in trace:
                if e["event"] == "sample" and e["completed_epochs"] == 1:
                    e.update(total_messages=previous["total_messages"], echoed_bytes=previous["echoed_bytes"])
        elif change == "final":
            trace.pop()
        elif change == "close":
            for report in (r["probe_final"], trace[-1]):
                report["authenticated_pair_closes"] -= 1
        elif change == "gap":
            del usage[20:26]
        else:
            usage[20]["fd_count"] = PLAN["guard"]["fds"] + 1
        try:
            load_readback.readback(r, lines(trace), lines(usage), b"")
        except ValueError as error:
            print("rejected", change, str(error))
        else:
            raise ValueError(f"accepted invalid evidence: {change}")


if __name__ == "__main__":
    require(SOURCE["git_head"] == PLAN["candidate"] and not SOURCE["working_tree_dirty"],
            "use the clean candidate as PYTHONPATH")
    require(list(PLAN["cases"]) == ["smoke", "rotation", "interrupt"], "case inventory")
    for label, budget in PLAN["cases"].items():
        with tempfile.TemporaryDirectory() as directory:
            replay(label, budget, Path(directory))
