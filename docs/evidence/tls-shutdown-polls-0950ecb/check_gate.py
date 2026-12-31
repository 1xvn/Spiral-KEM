"""Check the saved series and optionally its private original streams."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "tls-receive-records-0950ecb"))
from gate import pending_prefix
from receive import ELF, HEADERS, associate, check_series, originals, require, sha

GATES = "6373b814fdcce7728dff51aec00bc3b4d908c46a0b994518bdf0bd9891bf78a2"
CASES = [
    ("1-tls", 4, [3, 5, 7, 9], {25: "writev"}),
    ("2-spiral", 4, [3, 5, 7, 9], {35: "writev", 67: "read7"}),
    ("3-spiral", 7, [3, 7, 9], {9: "TLS", 43: "read5", 65: "writev"}),
    ("4-tls", 4, [3, 5, 7, 9], {25: "writev"}),
]


def collect_gated(lab):
    report = originals(lab)
    raw = (lab / "raw/gates.json").read_bytes()
    gates = json.loads(raw)
    for gate, row in zip(gates, report["rows"], strict=True):
        require(gate["run"] == row["run"], "gate order")
        data = (lab / "raw" / (row["run"] + ".log")).read_bytes()
        require(sha(data) == row["log_sha256"], "changed log")
        prefix = pending_prefix(data)
        require(prefix is not None and len(prefix) == gate["prefix_bytes"]
                and sha(prefix) == gate["prefix_sha256"], "pre-shutdown prefix")
    return dict(report, gates=gates, gates_sha256=sha(raw))


def check(report):
    gates = report["gates"]
    require(sha((json.dumps(gates, indent=2) + "\n").encode()) ==
            report["gates_sha256"] == GATES, "shutdown observations")
    lengths = report["lengths"]
    require(sha((json.dumps(lengths) + "\n").encode()) ==
            report["headers_sha256"] == HEADERS, "application headers")
    rows = report["rows"]
    check_series(rows, CASES)
    for row, group, gate in zip(rows, lengths, gates, strict=True):
        name = row["run"]
        require(row["elf"] == ELF, "diagnostic executable")
        require(gate["run"] == name and 0 < gate["wait_ns"] < 2_000_000_000, "gate")
        require(gate["lengths"] == [19] and group == [[163], [1249], [137], [74]],
                "client record lengths")
        events = row["events"]
        records = associate(events)
        require([r[0] for r in records] == [69, *(g[0] for g in group), *gate["lengths"]],
                "server record lengths")
        require([r[1:3] for r in records] == [
            (0, 0), (0, 0), (3, 2), (5, 1 if name == "3-spiral" else 2), (7, 2), (9, 2)
        ], "server read and attempt")
        expected = {"2-spiral": [(74, 7, 2, 67)],
                    "3-spiral": [(69, 0, 0, 9), (137, 5, 1, 43)]}.get(name, [])
        warnings = [r for r in records if r[3] is not None]
        require(warnings == expected, "warning interval")
        lines = dict(events)
        for _, _, _, n in warnings:
            require(lines.get(n + 1) == "Tls13MessageDecrypter" and
                    lines.get(n + 2) == "decrypt_incoming", "decrypt frames")
        print(name, "shutdown poll", records[-1][1:3], "printed decrypt contexts", warnings)
    print("Four failed Memcheck runs. No root cause established.")


if __name__ == "__main__":
    saved = json.loads((HERE / "observations.json").read_bytes())
    check(saved)
    if len(sys.argv) != 1:
        if len(sys.argv) != 3 or sys.argv[1] != "--originals":
            raise SystemExit("check_gate.py [--originals LAB]")
        require(collect_gated(Path(sys.argv[2])) == saved, "private originals")
        print("Original streams and pre-shutdown prefixes match.")
