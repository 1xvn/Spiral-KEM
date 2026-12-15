"""Validate the run inventory and recompute medians and nearest-rank tails in ns."""
import argparse
from collections import Counter
import gzip
import json
import math
from pathlib import Path
import statistics

WARMUP = 30
SAMPLES = 300
TOTAL = WARMUP + SAMPLES
SIZES = {"opt2": (808, 1160), "ml-kem-512": (800, 768), "frodo1344-shake": (21520, 21696)}
OPERATIONS = ("keygen_ns", "encaps_ns", "decaps_ns")


def need(ok, message):
    if not ok:
        raise ValueError(message)


def read(file):
    if file.exists():
        return file.read_text(encoding="utf-8")
    return gzip.decompress(file.with_suffix(file.suffix + ".gz").read_bytes()).decode("utf-8")


def jsonl(file):
    data = read(file)
    need(data.endswith("\n"), f"truncated {file.name}")
    return [json.loads(line) for line in data.splitlines()]


def stats(values):
    ordered = sorted(values)
    need(all(type(x) is int and x > 0 for x in ordered), "invalid timing")
    return {"n": len(ordered), "median_ns": statistics.median(ordered),
            **{f"p{p}_ns": ordered[math.ceil(len(ordered) * p / 100) - 1] for p in (95, 99)}}


def check_kat(text):
    rows = [json.loads(line[line.index('{"count":'):]) for line in text.splitlines() if '{"count":' in line]
    need(rows == [{"count": i, "match": True, "failure_stage": None} for i in range(100)], "KAT coverage or mismatch")
    need("3 passed; 0 failed; 0 ignored;" in text, "provider test suite did not finish")
    return {"matched": len(rows), "mismatches": 0}


def kem(file):
    rows = jsonl(file)
    names = list(SIZES)
    need(len(rows) == TOTAL * len(names), "KEM row count")
    groups = {name: [] for name in names}
    for index, row in enumerate(rows):
        rnd, pos = divmod(index, len(names))
        direction = pos if rnd % 6 < 3 else (3 - pos)
        name = names[(rnd % 3 + direction) % 3]
        need((row["round"], row["position"], row["impl"]) == (rnd, pos, name), "KEM row order")
        need(row["phase"] == ("warmup" if rnd < WARMUP else "sample"), "KEM phase")
        need(row["ss_match"] is True and (row["pk_bytes"], row["ct_bytes"]) == SIZES[name], "KEM result or sizes")
        need(all(type(row[key]) is int and row[key] > 0 for key in OPERATIONS), "KEM timing")
        if rnd >= WARMUP:
            groups[name].append(dict(row, total_ns=sum(row[key] for key in OPERATIONS)))
    return {
        name: {"pk_bytes": SIZES[name][0], "ct_bytes": SIZES[name][1],
               **{key: stats(row[key] for row in sample) for key in (*OPERATIONS, "total_ns")}}
        for name, sample in groups.items()
    }


def channel(file):
    groups = {"opt2": [], "frodo1344-shake": []}
    rows = jsonl(file)
    need(rows.pop() == {"bench": "done", "warmup": WARMUP, "samples": SAMPLES}, "channel completion")
    events = iter(rows)
    frames = {"ClientHello": 147, "ServerHello": 21707, "ClientKey": 21772, "ServerFinished": 72}
    for rnd in range(TOTAL):
        for pos in range(2):
            name = "frodo1344-shake" if (rnd + pos) % 2 else "opt2"
            common = {"impl": name, "round": rnd, "position": pos}
            need(next(events) == {"bench": "start", **common}, "channel row order")
            if name == "frodo1344-shake":
                wire = [next(events) for _ in range(18)]
                tls = [r for r in wire if r.get("event") == "tls"]
                need(len(tls) == 2 and {row.get("role") for row in tls} == {"client", "server"} and all(
                    row.get("event") == "tls" and row.get("version") == "TLS1.3"
                    and row.get("alpn") == "spiral-kem/2-lab" and row["binding_hash"] == tls[0]["binding_hash"]
                    and (row["role"] != "client" or row["ca_verified"] is True) for row in tls
                ), "TLS and exporter evidence")
                trace = [r for r in wire if r.get("event") == "handshake_frame"]
                need(Counter((r["message"], r["direction"]) for r in trace) == Counter(
                    (message, direction) for message in frames for direction in ("tx", "rx")
                ) and all(r["event"] == "handshake_frame" and r["profile"] == "0xF103"
                          and r["frame_bytes"] == frames[r["message"]] for r in trace), "handshake frames")
                finished = {r["message"] for r in trace if r["validation"] == "finished_verified"}
                need(finished == {"ClientKey", "ServerFinished"}, "Finished validation")
                records = [r for r in wire if r.get("event") == "record"]
                need(Counter((r["message"], r["direction"], r["frame_bytes"]) for r in records)
                     == Counter({(kind, direction, size): 2
                                 for kind, size in (("DATA", 120), ("CLOSE", 57))
                                 for direction in ("rx", "tx")})
                     and all(r["profile"] == "0xF103" and r["verified"] is True for r in records),
                     "DATA or CLOSE frame evidence")
            row = next(events)
            need(all(row[k] == v for k, v in common.items()) and row["bench"] == "result"
                 and row["phase"] == ("warmup" if rnd < WARMUP else "sample") and row["payload_bytes"] == 64
                 and row["data_matched"] is True and row["authenticated_close"] is True, "channel verdict")
            if rnd >= WARMUP:
                groups[name].append(row)
    need(next(events, None) is None, "extra channel events")
    return {name: {key: stats(r[key] for r in sample)
                   for key in ("tcp_ns", "tls_spiral_ns", "roundtrip_ns", "close_ns")}
            for name, sample in groups.items()}


def dgh(directory):
    trials = jsonl(directory / "trials.jsonl")
    prep = jsonl(directory / "preparation.jsonl")
    original = json.loads(read(directory / "summary.json"))
    need(len(trials) == original["passed"] == 32 and original["mismatches"] == 0
         and len(prep) == 4 and [r["trial"] for r in trials] == list(range(32)), "DGH count")
    result = {key: stats(r[key] for r in rows) for rows in (prep, trials) for key in rows[0] if key.endswith("_ns")}
    need({key: value["median_ns"] for key, value in result.items()} == original["median_ns"], "DGH medians")
    sizes = json.loads(read(directory / "wire-sizes.json"))
    need(sizes["A"] == {"bytes": 46088, "sha256": prep[0]["sha256"]}
         and sizes["C"] == {"bytes": 15368, "sha256": trials[0]["ciphertext_sha256"]}, "DGH encoded fixture")
    return result


def python_kem(path):
    data = json.loads(read(path))
    need(data["verification"]["passed"] is True and data["environment"]["warmup_exchanges_each"] == WARMUP and
         data["environment"]["measured_exchanges_each"] == SAMPLES and
         data["environment"]["mlkem_distribution_version"] == "1.2.0", "Python configuration")
    rows = data["raw_timings_ns"]
    need(len(rows) == SAMPLES * 4 and len({(r["implementation"], r["round"]) for r in rows}) == len(rows),
         "Python row count")
    results = {}
    for name in ("opt2", "mlkem512"):
        selected = [row for row in rows if row["implementation"] == name]
        need(len(selected) == data["implementations"][name]["samples"] == SAMPLES
             and data["implementations"][name]["key_mismatches"] == 0
             and sorted(row["round"] for row in selected) == list(range(1, SAMPLES + 1)), "Python verdict")
        results[name] = {key: stats(r[key] for r in selected) for key in (
            "wire_keygen_ns", "wire_encapsulate_ns", "wire_decapsulate_ns", "wire_total_ns")}
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    folder = parser.parse_args().evidence
    for name in ("kat", "rust-build", "native-build", "kem", "channel", "protocol-smoke", "dgh", "python-kem"):
        need(read(folder / f"{name}.exit").strip() == "0", f"{name} exit")
    for name in ("kem", "channel", "protocol-smoke", "dgh", "python-kem"):
        need(not read(folder / f"{name}.stderr"), f"{name} stderr")
    smoke = json.loads(read(folder / "protocol-smoke.stdout"))
    need(smoke["status"] == "PASS" and smoke["frodo"]["both_finished_verified"]
         and smoke["frodo"]["both_authenticated_close"] and smoke["opt2"]["authenticated_close"],
         "protocol functional control")
    print(json.dumps({
        "kat": check_kat(read(folder / "kat.stdout")),
        "kem_native": kem(folder / "kem.stdout"),
        "channel": channel(folder / "channel.stdout"),
        "dgh_arithmetic": dgh(folder / "dgh"),
        "kem_python": python_kem(folder / "python-kem.json"),
    }, indent=2))


if __name__ == "__main__":
    main()
