"""Offline checks of this saved pair of runs, using the clean candidate's validation modules."""
from datetime import datetime
from hashlib import sha256
from pathlib import Path
import tarfile
import tempfile

import load_campaign as campaign
import load_readback
import short_operations

HERE = Path(__file__).resolve().parent
read = campaign.strict_json


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def rows(data):
    check(data.endswith(b"\n"), "truncated probe output")
    return [read(line) for line in data.splitlines()]


def interruption(plan):
    with tarfile.open(HERE / "interrupt.tar.gz") as archive:
        members = archive.getmembers()
        check(all(m.isfile() and m.name.startswith("operator/") and m.size < 2**20
                  for m in members), "operator inventory")
        files = {m.name.removeprefix("operator/"): archive.extractfile(m).read() for m in members}
    check(len(files) == len(members), "duplicate member")
    manifest = read(files.pop("SHA256.json"))
    check(manifest == {k: sha256(v).hexdigest() for k, v in files.items()}, "operator hashes")
    op = read(files["interrupt/operator-result.json"])
    raw = {k.removeprefix("interrupt/campaign/"): v for k, v in files.items()
           if k.startswith("interrupt/campaign/")}
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "campaign.tar.gz"
        path.write_bytes(files["interrupt/campaign.tar.gz"])
        with tarfile.open(path) as nested:
            entries = nested.getmembers()
            check(len(entries) == len(raw) and {m.name for m in entries} == {"campaign/" + k for k in raw}
                  and all(m.isfile() and m.size == len(raw[Path(m.name).name])
                          and nested.extractfile(m).read() == raw[Path(m.name).name] for m in entries),
                  "nested evidence")
        try:
            load_readback.review_archive(path)
        except ValueError as exc:
            check(str(exc) == "collector failed or inputs changed", "unexpected reader failure")
        else:
            raise ValueError("normal readback accepted interruption")
    source = campaign.source_snapshot()
    check(source["git_head"] == plan["candidate"] and not source["working_tree_dirty"]
          and source == read(raw["source-before.json"]) == read(raw["source-after.json"]), "candidate")
    result = read(raw["result.json"])
    check(result["binary_sha256"] == result["binary_sha256_after"] == plan["binary_sha256"]
          and op["runner_sha256"] == campaign.sha(Path(short_operations.__file__))
          and op["status"] == "passed" and op["classification"] == "expected_rejection"
          and op["no_matching_probe_after_cleanup"] is True and result["probe_final"] is None
          and short_operations.verdict("interrupt", op["collector_exit_code"], result, op["checks"]),
          "interrupt contract")
    events = rows(raw["probe.stdout.jsonl"])
    samples = [e for e in events if e["event"] == "sample"]
    limits = plan["interrupt"]
    check(events[7]["event"] == "traffic_started" and events[-1] == samples[-1]
          and samples[-1]["active"] == 64 and samples[-1]["total_messages"] > samples[0]["total_messages"]
          and 0 < result["collector_monotonic_elapsed_seconds"] <= limits["operator_deadline_seconds"]
          and 1 < len(samples) <= limits["max_probe_samples"]
          and 1 < len(rows(raw["clocks.jsonl"])) <= limits["max_clocks"]
          and 1 < len(rows(raw["resources.jsonl"])) <= limits["max_resources"], "stop bounds")
    pid = events[0]["pid"]
    wait = (HERE / "wait.txt").read_text().splitlines()
    parent, collector = [int(line.split()[0]) for line in wait[:2]]
    check(wait[0].endswith(f"kill({collector}, SIGINT) = 0")
          and wait[1].endswith(f"kill(-{pid}, SIGTERM <unfinished ...>")
          and wait[2].endswith("kill resumed>) = 0")
          and f"wait4({pid}," in wait[4] and "WTERMSIG(s) == SIGTERM" in wait[4]
          and f"wait4({collector}," in wait[6] and "WEXITSTATUS(s) == 1" in wait[6]
          and wait[7].endswith("exited with 0 +++"), "signal and wait")
    start, end, operator, reader, error = (HERE / "interrupt.txt").read_text().splitlines()
    elapsed = datetime.fromisoformat(end.split()[1]) - datetime.fromisoformat(start.split()[1])
    check(0 < elapsed.total_seconds() <= limits["outer_seconds"] and operator == "operator.exit 0"
          and reader == "reader.exit 1" and error == "ValueError: collector failed or inputs changed",
          "interrupt exits")
    print("interrupted", pid, "last verified echoes", samples[-1]["total_messages"],
          "SIGTERM, collector 1, operator 0, reader 1")
    return [pid, collector, parent]


def restart(plan, previous, events):
    receipt = read((HERE / "receipt.json").read_bytes())
    check(receipt["plan_sha256"] == campaign.sha(HERE / "budget.json")
          and receipt["candidate"] == plan["candidate"] and receipt["clean"] is True
          and receipt["binary_before"] == receipt["binary_after"] == plan["binary_sha256"]
          and receipt["prior_pids_absent_before_restart"] == previous
          and receipt["pid"] == events[0]["pid"] and receipt["pid"] not in previous
          and receipt["exit_code"] == 0 and receipt["removed"] is receipt["reaped"] is True
          and 0 < receipt["wall_seconds"] <= plan["restart"]["outer_seconds"]
          and not (HERE / "probe.stderr.log").read_bytes(), "restart receipt")
    cmd = read((HERE / "command.json").read_bytes())
    check(Path(cmd[0]).name == "load_probe" and cmd[1:] == [
        "--fixture-dir", "<private-fixture-dir>", "--duration-seconds", "1", "--connections", "1",
        "--payload", "16384", "--interval-ms", "5000", "--workers", "2"], "restart command")
    check([e["event"] for e in events] == "start limit_case limit_case rotation_started rotation_ready "
          "soak_started traffic_started sample closing_started sample final".split(), "saved phases")
    start, ready, last, final = events[0], events[4], events[-2], events[-1]
    check([start[k] for k in ("connections", "duration_seconds", "interval_ms", "payload_bytes", "workers")]
          == [1, 1, 5000, 16384, 2] and events[1]["status"] == events[2]["status"] == "passed"
          and (ready["active"], ready["pending"], ready["authenticated_pairs_total"]) == (1, 0, 7)
          and final["peak_authenticated_connections"] == 4 and final["traffic_epoch_elapsed_seconds"] >= 1,
          "setup and traffic")
    for report in (last, final):
        check((report["total_messages"], report["echoed_bytes"], report["completed_epochs"]) == (1, 16384, 1)
              and (report["active"], report["pending"]) == (0, 0)
              and report["kem"] == {"live_keys": 0, "executed_jobs": 21, "rejected_jobs": 0}, "echo and cleanup")
    check(final["status"] == "passed" and final["errors"] == []
          and final["authenticated_pairs_total"] == final["authenticated_pair_closes"] == 7
          and final["successful_endpoint_handshakes"] == 14 and final["bidirectional_payload_bytes"] == 32768
          and final["authenticated_close_for_all_completed_pairs"] is True
          and final["admission_released"] is True and final["auth_key_closed"] is True
          and final["final_resources"]["fd_count"] < final["resource_baseline"]["fd_count"], "close")
    print("restarted", receipt["pid"], "one 16384-byte echo, 7/7 authenticated closes, active/pending/live keys 0/0/0, exit 0")


if __name__ == "__main__":
    budget = read((HERE / "budget.json").read_bytes())
    previous = interruption(budget)
    trace = rows((HERE / "probe.stdout.jsonl").read_bytes())
    restart(budget, previous, trace)
    for field, bad in [("total_messages", 0), ("authenticated_pair_closes", 6),
                       ("active", 1), ("pending", 1), ("kem", {**trace[-1]["kem"], "live_keys": 1})]:
        try:
            restart(budget, previous, trace[:-1] + [{**trace[-1], field: bad}])
        except ValueError:
            print("rejected inconsistent", field)
        else:
            raise ValueError(f"accepted inconsistent {field}")
