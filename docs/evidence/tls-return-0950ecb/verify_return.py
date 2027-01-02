"""Validate the saved failed trial. Never interpret unavailable state as zero."""
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "tls-writev-0950ecb"))
from check import ELF, PROBE, extract, pending_prefix, require, sha, target
from prepare import generate

LOG = "c38f9765cb1d3717d12426a008f0167be1372c5c3f8a08e27a4b267074422d25"
WATCH = "1ca311ea513b47e648fe28ea959a7db90f141b6c5c5d27b4a43b4bad2fbe07b2"
SITES = b"seal-return 78 16 16\ncopy-source 78 16 16\nmatched-iovec 0 94\n"


def verify_sites(sites):
    require(sites == SITES, "missing, unavailable, unmatched or different observation")


def verify_saved(row):
    require(sha(generate().encode()) == row["observer_sha256"] == WATCH, "observer")
    require(row["elf"] == ELF and row["probe"] == PROBE, "diagnostic build")
    require(row["log_sha256"] == LOG and row["sites_sha256"] == sha(SITES), "digests")
    require(row["return"] == row["copy"] == [78, 16, 16], "source interval")
    require(row["iovec"] == [0, 94] and row["writev"] == [78, 16, 16], "destination")
    require(row["lines"] == [28, 30, 57], "printed context")
    require(row["exits"] == dict(debugger=0, memcheck=99, collector=1), "exits")
    require(row["errors"] == 4 and row["contexts"] == 1, "strict failure")


def originals(folder):
    raw = folder / "raw"
    row = json.loads((folder / "result.jsonl").read_bytes())
    require(row["run"] == "1-tls" and row["elf"] == ELF and row["memcheck"] == 99, "trial")
    require(row["negotiated"] == ["TLSv1.3", "TLS_AES_256_GCM_SHA384"]
            and row["writes"] == [146, 1232, 120, 57], "TLS fixture")
    require(0 < row["elapsed_ns"] < 75_000_000_000
            and 0 < int((folder / "elapsed_ns").read_text()) < 90_000_000_000, "deadlines")
    require((folder / "exit").read_text() == "1\n" and not (folder / "err").read_bytes(), "collector")
    require((raw / "debugger.exit").read_text() == "0\n"
            and all((raw / s).is_file() for s in ("ready", "done")), "debugger")
    hashes = [line.split()[0] for line in (folder / "before.sha256").read_text().splitlines()]
    require([hashes[i] for i in (0, 1, 3)] == [ELF, PROBE, WATCH], "pre-run digests")
    verify_sites((raw / "sites.txt").read_bytes())
    extract(folder, row)  # Console digest, EOF completion counters and Memcheck exit.
    data = (raw / "1-tls.log").read_bytes()
    require(sha(data) == row["log_sha256"] == LOG, "raw log")
    gate, = json.loads((raw / "gates.json").read_bytes())
    prefix = pending_prefix(data)
    require(prefix and gate["prefix_bytes"] == len(prefix) and gate["prefix_sha256"] == sha(prefix)
            and gate["lengths"] == [19] and gate["run"] == "1-tls", "gated EOF")
    require(json.loads((raw / "headers.json").read_bytes()) == [[[163], [1249], [137], [74]]],
            "application lengths")
    text = data.decode()
    require(target(text) == [28, 30, 57], "warning at the matched vector")
    require([s for s in text.splitlines() if s.startswith("PHASE ")] ==
            ["PHASE TLS", "PHASE setup", "PHASE joined"], "phase sequence")
    require([int(s.split()[-1]) for s in text.splitlines() if s.startswith("READ end ")] ==
            [40, 106, 40, 1192, 40, 80, 40, 17, 0], "read sequence")
    require(row["stats"] == dict(errors=4, contexts=1, suppressed_errors=0, suppressed_contexts=0)
            and text.count("ERROR SUMMARY:") == 1 and text.endswith(
                "ERROR SUMMARY: 4 errors from 1 contexts (suppressed: 0 from 0)\n"), "summary")


if __name__ == "__main__":
    verify_saved(json.loads((HERE / "observation.json").read_bytes()))
    if len(sys.argv) > 1:
        if len(sys.argv) != 3 or sys.argv[1] != "--originals":
            raise SystemExit("verify_return.py [--originals PRIVATE_TRIAL]")
        originals(Path(sys.argv[2]))
    print("Consistent saved failure. Marked at return and copy. Cause unresolved.")
