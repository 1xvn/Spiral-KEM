"""Read this four-session archive only. Exit 0 verifies evidence of a failure."""
import hashlib
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
# (case, errors, pending polls by read index, first lines of printed contexts)
CASES = [
    ("1-tls", 4, [3, 5, 7, 9], {19: "writev"}),
    ("2-spiral", 6, [3, 7], {8: "TLS", 35: "read5", 56: "writev"}),
    ("3-spiral", 4, [3, 5, 7], {27: "writev", 58: "read7"}),
    ("4-tls", 4, [3, 5, 7, 9], {19: "writev"}),
]
SIZES = (40, 106, 40, 1192, 40, 80, 40, 17, 1)
WRITE = "Syscall param writev(vector[0]) points to uninitialised byte(s)"
BRANCH = "Conditional jump or move depends on uninitialised value(s)"
ORIGIN = "Uninitialised value was created by a stack allocation"
SYMBOLS = ("writev (writev.c:26)", "SyncWriteAdapter", "Tls13MessageDecrypter",
           "poll_fill_buf", "ReadExact", "ReadProbe", "channel::Session",
           "eddsa_digest", "fork_finish")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def extract(folder, row):
    base = folder / "raw" / row["run"]
    raw = base.with_suffix(".log").read_bytes()
    console = base.with_suffix(".stdout").read_bytes()
    require(sha(raw) == row["log_sha256"] and sha(console) == row["stdout_sha256"], "digest")
    port, end = console.decode().splitlines()
    mode = base.name.split("-")[1]
    require(0 < int(port) < 65536 and end == f"complete {mode} active=0 pending=0 live_keys=0",
            "completion")
    require(base.with_suffix(".exit").read_text() == "99\n", "tool exit")
    events = []
    for i, line in enumerate(raw.decode().splitlines(), start=1):
        item = re.sub(r"^==\d+== +", "", line)
        if (item in (WRITE, BRANCH, ORIGIN) or re.fullmatch(
                r"PHASE (TLS|setup|joined)|READ (begin \d+|end \d+|pending|error)|"
                r"ERROR SUMMARY: \d+ errors from \d+ contexts \(suppressed: \d+ from \d+\)", item)):
            events.append([i, item])
        elif re.match(r"(at|by) 0x", item):
            for symbol in SYMBOLS:
                if symbol in item:
                    events.append([i, symbol])
                    break
    return events


def check(rows):
    check_series(rows, CASES)


def check_series(rows, cases):
    require(len(rows) == len(cases) == 4, "incomplete set")
    for key in ("elf", "leaf", "log_sha256", "stdout_sha256"):
        require(all(re.fullmatch("[0-9a-f]{64}", row[key]) for row in rows), key)
        if key != "stdout_sha256":
            require(len({r[key] for r in rows}) == (4 if key == "log_sha256" else 1), key)
    for row, (name, errors, expected, contexts) in zip(rows, cases):
        require(row["run"] == name and row["writes"] == [146, 1232, 120, 57], "fixture")
        require(row["negotiated"] == ["TLSv1.3", "TLS_AES_256_GCM_SHA384"], "TLS")
        require(row["stats"] == dict(errors=errors, contexts=len(contexts),
                                     suppressed_contexts=0, suppressed_errors=0), "statistics")
        require(row["memcheck"] == 99 and 0 < row["elapsed_ns"] < 75_000_000_000, "exit or time")
        events = row["events"]
        numbers = [n for n, _ in events]
        require(numbers == sorted(set(numbers)), "line order")
        require(events[-1][1] == f"ERROR SUMMARY: {errors} errors from {len(contexts)} contexts "
                "(suppressed: 0 from 0)", "summary")
        require(sum(text.startswith("ERROR SUMMARY:") for _, text in events) == 1, "extra summary")
        require(sum(text == ORIGIN for _, text in events) == len(contexts), "origin count")
        phases = [s for _, s in events if s.startswith("PHASE ")]
        require(phases == ["PHASE TLS", "PHASE setup", "PHASE joined"], "phases")
        reads, pending, found = 0, [], {}
        active = False
        phase = None
        for index, (number, text) in enumerate(events):
            if text.startswith("PHASE "):
                phase = text
                if phase == "PHASE joined":
                    require(reads == 9 and not active, "early shutdown")
            if text.startswith("READ begin"):
                require(phase == "PHASE setup", "read phase")
                require(not active and reads < len(SIZES)
                        and text == f"READ begin {SIZES[reads]}", "read request")
                active = True
            elif text.startswith("READ "):
                require(active, "unpaired poll")
                active = False
                if text == "READ pending":
                    pending.append(reads + 1)
                else:
                    require(text == f"READ end {0 if reads == 8 else SIZES[reads]}", "read result")
                    reads += 1
            elif text in (BRANCH, WRITE):
                site = "writev" if text == WRITE else f"read{reads+1}" if active else "TLS"
                found[number] = site
                tail = [s for _, s in events[index + 1:]]
                stack = tail[:tail.index(ORIGIN)]
                require(not any(s in (BRANCH, WRITE) for s in stack), "overlapping contexts")
                require(tail[len(stack) + 1] == ("fork_finish" if site == "TLS" else "eddsa_digest"),
                        "reported allocation")
                if site == "writev":
                    require("writev (writev.c:26)" in stack and "SyncWriteAdapter" in stack, "write")
                else:
                    require(stack[0] == "Tls13MessageDecrypter", "decrypt")
                    if active:
                        require(set(("ReadProbe", "ReadExact", "channel::Session")) <= set(stack),
                                "record reader")
                    else:
                        require(phase == "PHASE TLS", "accept")
        require(reads == 9 and not active and pending == expected and found == contexts, name)
        print(name, "polls", reads + len(pending), "pending", pending,
              "contexts", found, "Memcheck 99")


if __name__ == "__main__":
    rows = json.loads((HERE / "observations.json").read_bytes())
    check(rows)
    if len(sys.argv) > 1:
        if len(sys.argv) != 3 or sys.argv[1] != "--originals":
            raise SystemExit("usage: replay.py [--originals private-directory]")
        folder = Path(sys.argv[2])
        require((folder / "exit").read_text() == "1\n" and not (folder / "err").read_bytes(),
                "collector")
        require(sha((folder / "src/protocol_rust/target/release/examples/matched_tls").read_bytes())
                == rows[0]["elf"], "executable")
        originals = [json.loads(line) for line in (folder / "result.jsonl").read_bytes().splitlines()]
        require(rows == [dict(r, events=extract(folder, r)) for r in originals], "originals")
        print("Verified diagnostic ELF, collector, logs and console outputs")
