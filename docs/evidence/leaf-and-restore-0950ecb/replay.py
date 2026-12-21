"""Check only the three archived TLS leaf comparisons. Never turn tool failures into passes."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "memory-0950ecb" / "receive"))
import check as previous

require = previous.require
SITES = json.loads((Path(previous.__file__).parent / "sites.json").read_bytes())["images"]
MGF = "ring::rsa::padding::mgf1"
# Name, verified TLS leaf, error/context counts, selected log lines, caller index, read index.
CASES = [
    ("ed25519", "ed25519", 3, 2, 35, 47, 5, 0),
    ("rsa2048", "rsa2048", 5, 3, 19, 31, 5, 1),
    ("spiral", "rsa2048", 5, 3, 54, 68, 6, 0),
]


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def extract(folder, spec):
    name, kind, errors, contexts, lo, hi, caller, _ = spec
    case = "success" if name == "spiral" else "tls-only-aes256"
    base = folder / name
    raw = (base / "result.json").read_bytes()
    item, = json.loads(raw)
    peer, console = base.with_suffix(".out").read_text().splitlines()
    match = re.fullmatch("verified peer " + kind + r" certificate_sha256 ([0-9a-f]{64})", peer)
    require(match and json.loads(console) == {k: v for k, v in item.items()
                                             if k not in ("report", "stderr")}, "peer or console")
    require(base.with_suffix(".err").read_bytes() == b"" and item["stderr"] == ""
            and "error" not in item and item["case"] == case and item["expected_exit"] == 0,
            "incomplete session")
    if name == "spiral":
        report = item["report"]
        session, = report["sessions"]
        require(report["status"] == "passed" and report["kem"]["live_keys"] == 0
                and report["auth_key_closed"] and report["admission_released"]
                and session["authenticated_close"] and session["messages"] == 1, "session")
    require(item["memcheck_log_path"] == case + ".log", "log name")
    raw_log = previous.checked(base / (case + ".log"), item["memcheck_log_sha256"])
    log = raw_log.decode()
    lines = log.splitlines()
    stats = previous.parse_memcheck(log)["summary"]
    require("Using Valgrind-3.24.0 " in log and "ERROR SUMMARY:" in lines[-1]
            and stats == dict(errors=errors, contexts=contexts, suppressed_errors=0,
                              suppressed_contexts=0) and item["memcheck_errors"] == errors, "summary")
    part = lines[lo - 1:hi]
    stack = [re.sub(r"^==\d+==\s*(?:(?:at|by) 0x[0-9A-F]+: )?", "", line).split(" (in /")[0]
             for line in part]
    use, frame = (int(re.search(r"0x([0-9A-F]+):", part[i])[1], 16) for i in (1, caller))
    return dict(name=name, leaf=kind, peer_certificate_sha256=match[1], tls=item["tls"],
                binary_sha256=item["binary_sha256"], result_sha256=sha(raw),
                log_sha256=sha(raw_log), errors=errors, contexts=contexts,
                tool_exit=item["process_exit"], passed=item["passed"],
                collector_exit=int(base.with_suffix(".exit").read_text()),
                elapsed_ns=int(base.with_suffix(".ns").read_text()),
                lines=[lo, hi], use_mod_4096=use % 4096, caller_delta=frame - use, stack=stack)


def replay(rows):
    require(isinstance(rows, list) and len(rows) == len(CASES), "row count")
    for field in ("peer_certificate_sha256", "log_sha256", "result_sha256"):
        values = [row[field] for row in rows]
        require(all(re.fullmatch("[a-f0-9]{64}", v) for v in values)
                and len(set(values)) == len(rows), field)
    for row, spec in zip(rows, CASES):
        name, kind, errors, contexts, lo, hi, caller, read = spec
        elf = "spiral-lab" if name == "spiral" else "tls_control"
        require(row["name"] == name and row["leaf"] == kind
                and row["binary_sha256"] == previous.BASE["binary_sha256"][elf]
                and row["tls"] == dict(cipher=previous.SUITE, protocol="TLSv1.3"), "identity")
        require(all(type(row[k]) is int for k in ("errors", "contexts", "tool_exit",
                    "collector_exit", "elapsed_ns", "caller_delta", "use_mod_4096")), "counters")
        require(row["passed"] is False and row["collector_exit"] == 1 and row["tool_exit"] == 99
                and 0 < row["elapsed_ns"] < 75_000_000_000 and row["errors"] == errors
                and row["contexts"] == contexts and row["lines"] == [lo, hi], "strict status")
        origin = previous.EDDSA if kind == "ed25519" else MGF
        stack = row["stack"]
        require(len(stack) == hi - lo + 1 and stack[:2] == [previous.WARNING, previous.DECRYPT]
                and stack[-2:] == [previous.ORIGIN, origin], "diagnostic")
        if name == "spiral":
            require(stack[:-1] == previous.VERSIONS["normalized_target"][:-1], "session stack")
        else:
            require("::read_io" in stack[2] and "::poll_fill_buf" in stack[3]
                    and "::poll_read" in stack[4] and stack[caller] == "tls_control::main::{closure#0}",
                    "control stack")
        image = SITES[elf]
        use = int(image["decrypt"], 16) + 0x189
        pc = use + row["caller_delta"]
        require(use % 4096 == row["use_mod_4096"] and pc == int(image["read_calls"][read], 16) + 4,
                "wrong read site")
        print(name, "decrypt+0x189", "caller", hex(pc), origin, "strict failed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--originals", type=Path)
    options = parser.parse_args()
    saved = json.loads((HERE / "observations.json").read_bytes())
    replay(saved)
    if options.originals:
        require(saved == [extract(options.originals, spec) for spec in CASES], "archive mismatch")
        print("Three original logs, reports and collector exits matched")
