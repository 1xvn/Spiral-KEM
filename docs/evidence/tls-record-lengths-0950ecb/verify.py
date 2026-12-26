"""Check the archived length observations. A verified Memcheck failure stays failed."""
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "matched-tls-0950ecb"))
from replay import check_series, extract, require, sha

CASES = [
    ("1-tls", 4, [3, 5, 7, 9], {19: "writev"}),
    ("2-spiral", 4, [3, 7], {20: "read5", 41: "writev"}),
    ("3-spiral", 4, [3, 5, 7], {27: "writev", 58: "read7"}),
    ("4-tls", 4, [3, 5, 7, 9], {19: "writev"}),
]
ELF = "a005358532bece988ac26a7e2f61c6917cda5a585db95e64e2b9f27399f23e21"
HEADERS = "e91cb0ab9042298f12faa168799290586b0fdc452d0f8c341102a8ea79b5f3fb"


def collect(folder):
    require((folder / "exit").read_bytes() == b"1\n" and not (folder / "err").read_bytes(),
            "collector exit or stderr")
    headers = (folder / "raw/headers.json").read_bytes()
    rows = [json.loads(line) for line in (folder / "result.jsonl").read_bytes().splitlines()]
    # Validate the fixed order before using any run name as a filename.
    require([r["run"] for r in rows] == [case[0] for case in CASES], "runs")
    fields = {"run", "elf", "leaf", "negotiated", "writes", "memcheck", "elapsed_ns",
              "stats", "log_sha256", "stdout_sha256"}
    for row in rows:
        require(set(row) == fields, "collector fields")
        row["events"] = extract(folder, row)
    return dict(headers_sha256=sha(headers), lengths=json.loads(headers), rows=rows)


def verify(report):
    require(report["headers_sha256"] == HEADERS, "header digest")
    groups = report["lengths"]
    require(sha((json.dumps(groups) + "\n").encode()) == HEADERS, "header bytes")
    require(groups == [[[163], [1249], [137], [74]]] * 4, "record grouping")
    require(all(type(n) is int for row in groups for group in row for n in group),
            "header length type")
    rows = report["rows"]
    require(all(r["elf"] == ELF for r in rows), "diagnostic ELF")
    check_series(rows, CASES)
    print("16 client sends, one outbound record each. Strict Memcheck failed in all four runs.")


if __name__ == "__main__":
    report = json.loads((HERE / "observations.json").read_bytes())
    verify(report)
    if len(sys.argv) > 1:
        if len(sys.argv) != 3 or sys.argv[1] != "--originals":
            raise SystemExit("verify.py [--originals LAB]")
        require(collect(Path(sys.argv[2])) == report, "raw evidence mismatch")
        print("Original headers, collector results, logs, console output and exits match.")
