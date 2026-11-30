"""Finite local DGH-RRT and pinned OPT2 experiment using public fixture streams."""
import argparse
import gc
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import statistics
import subprocess
import sys
import time
from unittest.mock import patch

import dgh_rrt as d
import wire

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OPT2 = ROOT / "code/opt2/spiral_kem_toy_v031_opt2.py"
BASELINE = "2605059a9545741d0f1764966408c30dfa3a1048"
OPT2_HASH = "74c1ff02669d5b6eea87ccf650bc6930bc1822ffe8568fa68ce79fb29958a118"
SEED = "DGH-RRT-local-v1"
WIDTH = d.H * d.ELL


def digest(data):
    return hashlib.sha256(data).hexdigest()


def host_environment():
    system = platform.system()
    platform_name = platform.platform()
    os_name = platform_name
    cpu = platform.processor() or platform.machine()
    if system == "Linux":
        try:
            os_name = platform.freedesktop_os_release().get("PRETTY_NAME", os_name)
        except OSError:
            pass
        try:
            lines = Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines()
            cpu = next((line.partition(":")[2].strip() for line in lines
                        if line.partition(":")[0].strip() in ("model name", "Hardware")), cpu)
        except OSError:
            pass
    get_affinity = getattr(os, "sched_getaffinity", None)
    return {"os": os_name, "platform": platform_name, "architecture": platform.machine(),
            "cpu": cpu, "logical_cpu_count": os.cpu_count(),
            "cpu_affinity": sorted(get_affinity(0)) if get_affinity else None}


def fixture_rng(trial, role):
    seed = hashlib.sha256(f"{SEED}/{trial}/{role}".encode("ascii")).digest()
    return random.Random(int.from_bytes(seed, "big"))


def timed(function, *args):
    start = time.perf_counter_ns()
    value = function(*args)
    return value, time.perf_counter_ns() - start


def sample_poly(rng, low, high):
    return tuple(rng.randint(low, high) for _ in range(d.N))


def record_wire(out, trial, name, data, row):
    row[name + "_bytes"] = len(data)
    row[name + "_sha256"] = digest(data)
    if trial == 0:
        (out / (name + ".bin")).write_bytes(data)


def check_observations(observed, s, signed_shifts, e0, e1):
    """Compute T^t e0 with index rotations, independently of R matrix multiplication."""
    mismatches = 0
    max_abs = 0
    for j, block in enumerate(observed):
        for i, y in enumerate(block):
            e = e1[j][i]
            for r, row in enumerate(signed_shifts):
                k, sign = row[j]
                e += (sign if i >= k else -sign) * e0[r][(i - k) % d.N]
            max_abs = max(max_abs, abs(e))
            clean = (1 << (j % d.ELL)) * s[j // d.ELL][i]
            mismatches += (y - clean - e) % d.Q != 0
    return mismatches, max_abs


def dgh_matrix(trial):
    ar = fixture_rng(trial, "A0")
    a0 = tuple(tuple(sample_poly(ar, 0, d.Q - 1) for _ in range(wire.M0)) for _ in range(d.H))
    tr = fixture_rng(trial, "T")
    shifts = tuple(tuple((tr.randint(1, d.N - 1), tr.choice((-1, 1))) for _ in range(WIDTH))
                   for _ in range(wire.M0))
    t = tuple(tuple(d.ZERO[:k] + (sign % d.Q,) + d.ZERO[k + 1:] for k, sign in row) for row in shifts)
    return a0, t, shifts


def dgh_input(trial):
    zr, wr = fixture_rng(trial, "cycle"), fixture_rng(trial, "representative")
    z = tuple(sample_poly(zr, -d.Q, d.Q - 1) for _ in range(d.H)) + (d.ZERO,)
    w = tuple(sample_poly(wr, -d.Q, d.Q - 1) for _ in range(3))
    er0, er1 = fixture_rng(trial, "e0"), fixture_rng(trial, "e1")
    e0 = tuple(sample_poly(er0, -3, 3) for _ in range(wire.M0))
    e1 = tuple(sample_poly(er1, -4, 4) for _ in range(WIDTH))
    return z, w, e0, e1


def dgh_trial(trial, out):
    a0, t, shifts = dgh_matrix(trial)
    a, trapdoor = d.public_and_trapdoor(a0, t)
    z, w, e0, e1 = dgh_input(trial)
    s = d.secret_from_cycle(z, w)
    public = wire.encode(b"A", a)
    parsed = wire.decode(b"A", public)
    row = {"AS_equals_G": d.matmul(parsed, trapdoor) == d.gadget(), "A_roundtrip": parsed == a}
    record_wire(out, trial, "dgh_A", public, row)
    noise0, noise1 = d.pi(e0), d.pi(e1)
    prepared, row["public_matrix_pack_ns"] = timed(d.prepare_public_matrix, parsed)
    ciphertext, row["forward_ns"] = timed(d.forward, prepared, s, noise0, noise1)
    encoded = wire.encode(b"C", (ciphertext,))
    (received,) = wire.decode(b"C", encoded)
    row["C_roundtrip"] = received == ciphertext
    record_wire(out, trial, "dgh_C", encoded, row)
    prepared_trapdoor = d.prepare_trapdoor(trapdoor)
    start = time.perf_counter_ns()
    try:
        recovered = d.recover(prepared_trapdoor, received)
    except ValueError as exc:
        recovered = None
        row["decoder_error"] = str(exc)
    row["recover_ns"] = time.perf_counter_ns() - start
    row["secret_match"] = recovered is not None and recovered.secret == s
    row["class_match"] = recovered is not None and recovered.homology == d.pi(z)[1:3]
    row["cycle_match"] = recovered is not None and recovered.reduced_cycle == (*s, d.ZERO)
    observed = d.matvec(d.transpose(trapdoor), received)
    row["identity_mismatches"], row["max_abs_E"] = check_observations(observed, s, shifts, e0, e1)
    row["identity_coefficients"] = sum(map(len, observed))
    row["ok"] = (all(row[k] for k in ("AS_equals_G", "A_roundtrip", "C_roundtrip", "secret_match",
                                      "class_match", "cycle_match"))
                 and row["identity_mismatches"] == 0 and row["identity_coefficients"] == WIDTH * d.N
                 and row["max_abs_E"] <= wire.M0 * 3 + 4 <= d.BOUND)
    return row


def opt2_trial(opt2, trial, out):
    kem = opt2.SpiralKEM()
    row = {}
    with patch.object(opt2.secrets, "token_bytes", new=fixture_rng(trial, "opt2").randbytes):
        pk, sk = kem.keygen()
        public = kem.serialize_public_key_compact(pk)
        parsed = kem.deserialize_public_key_compact(public)
        (ct, key), row["encapsulate_ns"] = timed(kem.encapsulate, parsed)
    encoded = kem.serialize_ciphertext_compact(ct)
    received = kem.deserialize_ciphertext_compact(encoded)
    recovered, row["decapsulate_ns"] = timed(kem.decapsulate, sk, received)
    row["ok"] = parsed == pk and received == ct and recovered == key and len(key) == 32
    record_wire(out, trial, "opt2_pk", public, row)
    record_wire(out, trial, "opt2_ct", encoded, row)
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new directory")
    parser.add_argument("--trials", type=int, default=32)
    args = parser.parse_args()
    if args.trials < 1:
        parser.error("at least one measured trial required")
    out = args.output
    out.mkdir(parents=True, exist_ok=False)
    sources = [OPT2, *sorted(HERE.glob("*.py"))]
    files = [p.relative_to(ROOT).as_posix() for p in sources]
    subprocess.run(["git", "diff", "--exit-code", "HEAD", "--", *files], cwd=ROOT, check=True)
    subprocess.run(["git", "ls-files", "--error-unmatch", "--", *files], cwd=ROOT,
                   stdout=subprocess.DEVNULL, check=True)
    hashes = {name: digest(path.read_bytes()) for name, path in zip(files, sources, strict=True)}
    if hashes[OPT2.relative_to(ROOT).as_posix()] != OPT2_HASH:
        raise RuntimeError("OPT2 baseline digest mismatch")
    sys.path.insert(0, str(OPT2.parent))
    import spiral_kem_toy_v031_opt2 as opt2

    host = host_environment()
    host["affinity"] = host.pop("cpu_affinity")
    report = {**host, "source_commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT,
                                                       text=True).strip(),
              "baseline_commit": BASELINE, "source_sha256": hashes, "seed_namespace": SEED,
              "requested": args.trials, "warmup_trial": -1, "python": sys.version,
              "gc_enabled": gc.isenabled(),
              "clock": str(time.get_clock_info("perf_counter")), "argv": sys.argv,
              "m0": wire.M0, "n": d.N, "q": d.Q, "h": d.H, "ell": d.ELL, "radius": d.BOUND}
    (out / "environment.json").write_text(json.dumps(report, indent=2) + "\n")
    rows = []
    with (out / "trials.jsonl").open("x", buffering=1) as raw:
        for trial in range(-1, args.trials):
            if trial % 2 == 0:
                dg = dgh_trial(trial, out)
                op = opt2_trial(opt2, trial, out)
                order = "dgh,opt2"
            else:
                op = opt2_trial(opt2, trial, out)
                dg = dgh_trial(trial, out)
                order = "opt2,dgh"
            row = {"trial": trial, "order": order, "dgh": dg, "opt2": op}
            raw.write(json.dumps(row) + "\n")
            if trial >= 0:
                rows.append(row)
            elif not (dg["ok"] and op["ok"]):
                raise RuntimeError("warm-up failed")
    stats = {}
    for name, fields in (("dgh", ("public_matrix_pack_ns", "forward_ns", "recover_ns")),
                         ("opt2", ("encapsulate_ns", "decapsulate_ns"))):
        for field in fields:
            stats[field] = statistics.median(row[name][field] for row in rows)
    summary = {"completed": len(rows), "dgh_failures": sum(not r["dgh"]["ok"] for r in rows),
               "opt2_failures": sum(not r["opt2"]["ok"] for r in rows),
               "max_abs_E": max(r["dgh"]["max_abs_E"] for r in rows),
               "identity_coefficients": sum(r["dgh"]["identity_coefficients"] for r in rows),
               "median_ns": stats}
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary))
    return int(bool(summary["dgh_failures"] or summary["opt2_failures"]))


if __name__ == "__main__":
    sys.exit(main())
