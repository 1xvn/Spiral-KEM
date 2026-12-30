"""Validate this diagnostic series only. A complete archive still records failure."""
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "tls-record-lengths-0950ecb"))
from verify import HEADERS, collect
from replay import BRANCH, WRITE, check_series, require, sha

ELF = "2c6d946449f3a8447d665edd2e4b15c922c3ef8c5f786ebd75294457ba77c1a7"
CASES = [
    ("1-tls", 4, [3, 5, 7, 9], {25: "writev"}),
    ("2-spiral", 4, [3, 5, 7], {35: "writev", 67: "read7"}),
    ("3-spiral", 5, [3, 7], {27: "read5", 49: "writev"}),
    ("4-tls", 4, [3, 5, 7, 9], {25: "writev"}),
]


def originals(lab):
    report = collect(lab)
    for row in report["rows"]:
        # Bind the extra markers to the exact bytes checked by the previous extractor.
        raw = (lab / "raw" / (row["run"] + ".log")).read_bytes()
        require(sha(raw) == row["log_sha256"], "changed log")
        for number, text in enumerate(raw.decode().splitlines(), 1):
            if text.startswith("RECORD"):
                require(re.fullmatch(r"RECORD (begin [0-9]+|ok)", text), "marker")
                row["events"].append([number, text])
            elif "RecordLayer>::decrypt_incoming" in text:
                row["events"].append([number, "decrypt_incoming"])
        row["events"].sort()
    return report


def associate(events):
    # Each entry is (ciphertext length, logical read, poll attempt, warning line).
    # Read zero is before setup. Pending polls do not advance the logical read.
    records = []
    phase = active = None
    stack_seen = origin_seen = False
    read = attempt = 0
    polling = False
    for line, item in events:
        if item.startswith(("PHASE ", "READ ")):
            require(active is None, "record crosses poll or phase")
        if item.startswith("PHASE "):
            phase = item
        elif item.startswith("READ begin "):
            polling = True
            attempt += 1
        elif item.startswith("READ "):
            polling = False
            if item.startswith("READ end "):
                read += 1
                attempt = 0
        elif item.startswith("RECORD begin "):
            require(active is None and (phase == "PHASE TLS" or polling), "record outside poll")
            stack_seen = origin_seen = False
            active = [int(item.split()[-1]), read + 1 if polling else 0, attempt, None]
        elif item == BRANCH:
            require(active is not None and active[3] is None, "unpaired decrypt context")
            active[3] = line
        elif item == "decrypt_incoming":
            require(active is not None and active[3] == line - 2, "decrypt stack")
            stack_seen = True
        elif item in ("eddsa_digest", "fork_finish") and active is not None:
            expected = "fork_finish" if phase == "PHASE TLS" else "eddsa_digest"
            require(item == expected and not origin_seen, "unexpected record origin")
            require(stack_seen, "origin before decrypt stack")
            origin_seen = True
        elif item == "RECORD ok":
            require(active is not None, "unpaired return")
            require(active[3] is None or origin_seen, "return before origin")
            records.append(tuple(active))
            active = None
        elif item.startswith("RECORD"):
            raise ValueError("unknown marker")
        elif item == WRITE:
            require(active is None, "unexpected interleaving")
    require(active is None, "incomplete record")
    return records


def check(report):
    groups = report["lengths"]
    require(report["headers_sha256"] == sha((json.dumps(groups) + "\n").encode()) == HEADERS,
            "client header sidecar")
    require(groups == [[[163], [1249], [137], [74]]] * 4, "client lengths")
    rows = report["rows"]
    require(all(row["elf"] == ELF for row in rows), "wrong diagnostic ELF")
    check_series(rows, CASES)
    for row, sends in zip(rows, groups):
        name = row["run"]
        events = row["events"]
        records = associate(events)
        require([r[0] for r in records] == [69, *(s[0] for s in sends), 19], "server lengths")
        spiral = name.endswith("spiral")
        expected = [(0, 0), (0, 0), (3, 2), (5, 1 if name == "3-spiral" else 2),
                    (7, 2), (7, 2) if spiral else (9, 2)]
        require([r[1:3] for r in records] == expected, "poll mapping")
        lines = dict(events)
        warnings = [r for r in records if r[3] is not None]
        require(warnings == {"2-spiral": [(74, 7, 2, 67)],
                             "3-spiral": [(137, 5, 1, 27)]}.get(name, []), "warning record")
        for _, _, _, n in warnings:
            require(lines.get(n + 1) == "Tls13MessageDecrypter" and
                    lines.get(n + 2) == "decrypt_incoming", "missing stack frames")
        print(name, "record/read/attempt/warning-line", records)
    print("Strict Memcheck failed in all four runs.")


if __name__ == "__main__":
    saved = json.loads((HERE / "observations.json").read_bytes())
    check(saved)
    if len(sys.argv) != 1:
        if len(sys.argv) != 3 or sys.argv[1] != "--originals":
            raise SystemExit("receive.py [--originals LAB]")
        require(originals(Path(sys.argv[2])) == saved, "archive mismatch")
        print("Original records match.")
