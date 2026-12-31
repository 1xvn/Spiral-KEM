"""Cross-check the published 0950ecb observations without running any server."""
from collections import Counter
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
SERIES = ("matched-tls", "tls-record-lengths", "tls-receive-records", "tls-shutdown-polls")
for name in SERIES:
    sys.path.insert(0, str(ROOT / (name + "-0950ecb")))

import replay
import verify
import receive
import check_gate

PIN = "0950ecb629a9da413b40e06450a16a626f4ead3c"


def load(name, filename="observations.json"):
    return json.loads((ROOT / (name + "-0950ecb") / filename).read_bytes())


def check_recovery(memory, interrupted, restore, builds):
    writer = memory["binary_sha256"]["spiral-lab"]
    replay.require(memory["source"] == interrupted["candidate"] == PIN, "candidate")
    replay.require(re.fullmatch("[a-f0-9]{64}", writer) and
                   writer == interrupted["elf_sha256"] == interrupted["final_elf_sha256"]
                   == interrupted["fresh"]["server_elf_sha256"], "retained release")
    _, final = builds.split("\nfinal\n")
    pair = re.findall(r"^(\w+) ELF ([0-9a-f]{64}) ", final, re.M)
    replay.require(len(pair) == 2 and [k for k, _ in pair] == ["a", "c"], "final pair")
    restorer = pair[0][1]
    replay.require(restorer == pair[1][1] and writer != restorer, "independent build")
    lines = restore.splitlines()
    replay.require(lines[0] == f"candidate {PIN} writer {writer} restorer {restorer}" and
                   [s for s in lines if s.startswith("live server ELF")] ==
                   ["live server ELF " + restorer], "restore identities")
    return writer, restorer


def check_series(reports, releases):
    matched, lengths, records, shutdown = reports
    # Each existing reader validates its own fixtures, exits, stacks and summaries.
    replay.check(matched)
    verify.verify(lengths)
    receive.check(records)
    check_gate.check(shutdown)
    images = (verify.ELF, verify.ELF, receive.ELF, receive.ELF)
    replay.require(len(set(images)) == 2 and set(images).isdisjoint(releases),
                   "diagnostic and release identities")
    leaves, logs = set(), set()
    totals = {}
    for name, rows, image in zip(SERIES, (matched, lengths["rows"], records["rows"],
                                         shutdown["rows"]), images, strict=True):
        replay.require(all(row["elf"] == image for row in rows), "diagnostic pair")
        leaves.add(rows[0]["leaf"])
        counts = Counter()
        for row in rows:
            logs.add(row["log_sha256"])
            # Classify printed contexts only, after checking the original event order.
            phase = None
            for _, text in row["events"]:
                if text.startswith("PHASE "):
                    phase = text
                elif text == replay.BRANCH:
                    counts[phase] += 1
                elif text == replay.WRITE:
                    counts["writev"] += 1
        totals[name] = (counts["PHASE TLS"], counts["PHASE setup"], counts["writev"])
        replay.require(sum(totals[name]) == sum(row["stats"]["contexts"] for row in rows),
                       "unclassified context")
    replay.require(len(leaves) == 4, "reused leaf digest")
    replay.require(len(logs) == 16, "reused log digest")
    return totals


if __name__ == "__main__":
    releases = check_recovery(
        load("memory", "summary.json"), load("restore-interruption", "observation.json"),
        (ROOT / "leaf-and-restore-0950ecb/restore.txt").read_text(),
        (ROOT / "isolated-release-0950ecb/builds.txt").read_text())
    totals = check_series([load(name) for name in SERIES], releases)
    print("Backup writer and interrupted recovery:", releases[0])
    print("Independent restorer and final build pair:", releases[1])
    print("Printed contexts: TLS acceptance / application decrypt / writev")
    for name, counts in totals.items():
        print(name, *counts)
    print("16 distinct log digests, 4 leaf digests, 2 diagnostic ELFs. Strict diagnostics failed.")
