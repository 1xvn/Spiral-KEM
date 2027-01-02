"""Check this archived observation of a strict failure."""
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from prepare_slot import generate
from verify_return import ELF, PROBE, SITES, extract, pending_prefix, require, sha, target

WATCH = "d7bf92eb6232ab3685b8781c3882d2c11edbd0dcff4faa4de13e99ca54ed359b"
LOG = "a4405054b510609c2bb809d51ddb51abd5b8efae26efb7f78c447c0b61a1e429"
MARKERS = b"post-store 0xe3bd2 78 16 16\n" + SITES


def check_saved(row):
    require(row["observer"] == WATCH == sha(generate().encode()), "observer")
    require(row["elf"] == ELF and row["interposer"] == PROBE, "images")
    require(row["log"] == LOG and row["sites"] == sha(MARKERS), "digests")
    require(row["store_pc"] == "0xe3bd2" and row["after_pc"] == "0xe3bd6", "store")
    require(row["post_store"] == row["returned"] == row["copy"] == row["writev"] ==
            [78, 16, 16] and row["iovec"] == [0, 94], "different or missing range")
    require(row["lines"] == [28, 30, 57] and row["exits"] ==
            dict(debugger=0, memcheck=99, collector=1), "warning or exits")
    require(row["errors"] == 4 and row["contexts"] == 1, "failure")


def check_sites(sites):
    require(sites == MARKERS, "incomplete, unmatched or different observation")


def originals(folder):
    raw = folder / "raw"
    trial = json.loads((folder / "result.jsonl").read_bytes())
    require(trial["run"] == "1-tls" and trial["elf"] == ELF and trial["memcheck"] == 99, "trial")
    require(trial["negotiated"] == ["TLSv1.3", "TLS_AES_256_GCM_SHA384"]
            and trial["writes"] == [146, 1232, 120, 57], "TLS fixture")
    require(0 < trial["elapsed_ns"] < 75_000_000_000
            and 0 < int((folder / "elapsed_ns").read_text()) < 90_000_000_000, "deadlines")
    require((folder / "exit").read_text() == "1\n" and not (folder / "err").read_bytes(), "collector")
    require((raw / "debugger.exit").read_text() == "0\n"
            and all((raw / s).is_file() for s in ("ready", "done")), "debugger")
    hashes = [line.split()[0] for line in (folder / "before.sha256").read_text().splitlines()]
    require([hashes[i] for i in (0, 1, 3)] == [ELF, PROBE, WATCH], "pre-run digests")
    check_sites((raw / "sites.txt").read_bytes())
    extract(folder, trial)  # Verify stdout digest, server cleanup and Memcheck exit.
    data = (raw / "1-tls.log").read_bytes()
    require(sha(data) == trial["log_sha256"] == LOG, "log")
    gate, = json.loads((raw / "gates.json").read_bytes())
    prefix = pending_prefix(data)
    require(prefix and gate["prefix_bytes"] == len(prefix) and gate["prefix_sha256"] == sha(prefix)
            and gate["lengths"] == [19] and gate["run"] == "1-tls", "shutdown")
    require(json.loads((raw / "headers.json").read_bytes()) == [[[163], [1249], [137], [74]]],
            "application lengths")
    text = data.decode()
    require(target(text) == [28, 30, 57], "warning interval")
    require([s for s in text.splitlines() if s.startswith("PHASE ")] ==
            ["PHASE TLS", "PHASE setup", "PHASE joined"], "phases")
    require([int(s.split()[-1]) for s in text.splitlines() if s.startswith("READ end ")] ==
            [40, 106, 40, 1192, 40, 80, 40, 17, 0], "server reads")
    require(trial["stats"] == dict(errors=4, contexts=1, suppressed_errors=0, suppressed_contexts=0)
            and text.count("ERROR SUMMARY:") == 1 and text.endswith(
                "ERROR SUMMARY: 4 errors from 1 contexts (suppressed: 0 from 0)\n"), "strict failure")


if __name__ == "__main__":
    check_saved(json.loads((HERE / "observation.json").read_bytes()))
    if len(sys.argv) != 1:
        if len(sys.argv) != 3 or sys.argv[1] != "--originals":
            raise SystemExit("verify_slot.py [--originals PRIVATE_TRIAL]")
        originals(Path(sys.argv[2]))
    print("Saved failure verified. Full store, marked at the next instruction. Cause unresolved.")
