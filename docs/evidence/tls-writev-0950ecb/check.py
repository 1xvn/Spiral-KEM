"""Check the saved writev comparison. A match still describes a strict failure."""
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "tls-shutdown-polls-0950ecb"))
sys.path.insert(0, str(HERE.parent / "matched-tls-0950ecb"))
from gate import pending_prefix
from replay import WRITE, extract, require, sha

ELF = "2c6d946449f3a8447d665edd2e4b15c922c3ef8c5f786ebd75294457ba77c1a7"
PROBE = "f26b2abad615d712a2f398b361988374fe18c72d0e95bcecf714829078e2dd44"


def target(text):
    lines = text.splitlines()
    tx = [s.split()[2:] for s in lines if re.match(r"^\*\*\d+\*\* TX ", s)]
    require([x[:3] for x in tx] == [
        ["writev", str(i), str(n)] for i, n in
        [(0, 127), (1, 6), (2, 824), (0, 1002), (0, 94), (0, 142), (0, 79), (0, 24)]
    ], "vector sequence")
    require(tx[4][3:] == ["78", "94", "16"], "writev range")
    pos, = [i for i, s in enumerate(lines) if s.endswith(" TX writev 0 94 78 94 16")]
    warn, = [i for i, s in enumerate(lines) if s.endswith(" " + WRITE)]
    require(warn == pos + 1 or (warn == pos + 2 and "Thread " in lines[pos + 1]),
            "warning location")
    require(len(lines) > warn + 27 and "eddsa_digest" in lines[warn + 27], "origin line")
    stack = "\n".join(lines[warn:warn + 28])
    for symbol in ("writev (writev.c:26)", "poll_write_vectored_priv", "SyncWriteAdapter",
                   "ChunkVecBuffer", "78 bytes inside a block of size 94 alloc'd",
                   "PrefixedPayload", "Tls13MessageEncrypter", "send_appdata_encrypt",
                   "Uninitialised value was created by a stack allocation", "eddsa_digest"):
        require(symbol in stack, symbol)
    return [pos + 1, warn + 1, warn + 28]


def source(sites):
    require(sites == "copy-source 78 16 16\nmatched-iovec 0 94\n", "unverified copy or vector")


def read(folder, observed):
    raw = folder / "raw"
    require((folder / "exit").read_text() == "1\n" and not (folder / "err").read_bytes(), "collector")
    row = json.loads((folder / "result.jsonl").read_bytes())
    require(row["run"] == "1-tls" and row["elf"] == ELF and row["memcheck"] == 99, "build/exit")
    require(row["negotiated"] == ["TLSv1.3", "TLS_AES_256_GCM_SHA384"]
            and row["writes"] == [146, 1232, 120, 57], "fixture")
    require(0 < row["elapsed_ns"] < 75_000_000_000, "duration")
    hashes = (folder / "before.sha256").read_text().splitlines()
    require([line.split()[0] for line in hashes[:2]] == [ELF, PROBE], "binary digests")
    extract(folder, row)  # Also checks stdout digest, cleanup counters and tool exit file.
    data = (raw / "1-tls.log").read_bytes()
    require(sha(data) == row["log_sha256"], "log changed")
    gate, = json.loads((raw / "gates.json").read_bytes())
    prefix = pending_prefix(data)
    require(prefix and gate["prefix_bytes"] == len(prefix) and gate["prefix_sha256"] == sha(prefix)
            and gate["lengths"] == [19] and gate["run"] == "1-tls", "shutdown")
    require(json.loads((raw / "headers.json").read_bytes()) == [[[163], [1249], [137], [74]]],
            "application records")
    text = data.decode()
    require([s for s in text.splitlines() if s.startswith("PHASE ")] ==
            ["PHASE TLS", "PHASE setup", "PHASE joined"], "incomplete session")
    require([int(s.split()[-1]) for s in text.splitlines() if s.startswith("READ end ")] ==
            [40, 106, 40, 1192, 40, 80, 40, 17, 0], "server read sequence")
    e, c = (4, 1) if observed else (6, 3)
    require(row["stats"] == dict(errors=e, contexts=c, suppressed_errors=0, suppressed_contexts=0)
            and text.count("ERROR SUMMARY:") == 1 and text.endswith(
                f"ERROR SUMMARY: {e} errors from {c} contexts (suppressed: 0 from 0)\n"), "summary")
    result = dict(lines=target(text), log_sha256=sha(data), errors=e, contexts=c,
                  writev=[0, 94, 78, 94, 16], memcheck=99, collector=1)
    if observed:
        require((raw / "debugger.exit").read_text() == "0\n" and (raw / "done").is_file(),
                "observer incomplete")
        sites = (raw / "sites.txt").read_bytes()
        source(sites.decode())
        result.update(sites_sha256=sha(sites), copy_source=[78, 16, 16],
                      matched_iovec=[0, 94], debugger=0)
    return result


def check(rows):
    control, followup = rows
    for row, lines, counts in [(control, [58, 59, 86], (6, 3)), (followup, [28, 30, 57], (4, 1))]:
        require(row["lines"] == lines and (row["errors"], row["contexts"]) == counts, "record")
        require(row["memcheck"] == 99 and row["collector"] == 1, "strict failure")
        require(row["writev"] == [0, 94, 78, 94, 16], "writev")
        require(re.fullmatch("[0-9a-f]{64}", row["log_sha256"]), "digest")
    require(control["log_sha256"] == "2f035f4bf11d72876a8b4b4cba4e3c0774d41de29b775aec45232bf3b74e5bd0"
            and followup["log_sha256"] == "f06acf9a731b89737a36cfde467619960fea19273ba7590e8d0662d3395071a6"
            and "copy_source" not in control,
            "separate observations")
    require(followup["matched_iovec"] == [0, 94] and followup["debugger"] == 0
            and followup["copy_source"] == [78, 16, 16], "source")
    require(followup["sites_sha256"] == sha(b"copy-source 78 16 16\nmatched-iovec 0 94\n"), "sites")


if __name__ == "__main__":
    rows = json.loads((HERE / "observations.json").read_bytes())
    check(rows)
    if len(sys.argv) != 1:
        if len(sys.argv) != 4 or sys.argv[1] != "--originals":
            raise SystemExit("check.py [--originals BOUNDARY FOLLOWUP]")
        require([read(Path(sys.argv[2]), False), read(Path(sys.argv[3]), True)] == rows, "originals")
    print("Saved comparison consistent. Both strict checks failed. Cause unresolved.")
