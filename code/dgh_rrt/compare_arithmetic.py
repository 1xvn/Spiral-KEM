"""Measure the original and integrated arithmetic on identical public fixtures."""

import argparse
import gc
import json
import os
from pathlib import Path
import platform
import statistics
import subprocess
import sys
from types import ModuleType

import dgh_rrt as d
from experiment import HERE, ROOT, SEED, check_observations, dgh_input, dgh_matrix, digest, timed
import wire

BASELINE = "03acd4f48745283245f04bd42a106be7c4a06ff5"
MATRIX_COUNT = 4
INPUTS_PER_MATRIX = 8


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def load_reference():
    spec = f"{BASELINE}:code/dgh_rrt/dgh_rrt.py"
    source = git("show", spec)
    module = ModuleType("dgh_rrt_reference")
    sys.modules[module.__name__] = module
    exec(compile(source, spec, "exec"), module.__dict__)
    return module, digest(source)


def paired(old, new, old_args, new_args, reverse):
    if reverse:
        after, new_ns = timed(new, *new_args)
        before, old_ns = timed(old, *old_args)
    else:
        before, old_ns = timed(old, *old_args)
        after, new_ns = timed(new, *new_args)
    return before, after, old_ns, new_ns


def prepare_fixture(reference, index):
    a0, t, shifts = dgh_matrix(index)
    (matrix, trapdoor), construct_ns = timed(d.public_and_trapdoor, a0, t)
    if (matrix, trapdoor) != reference.public_and_trapdoor(a0, t):
        raise RuntimeError("public matrix or trapdoor differs from the baseline")
    encoded = wire.encode(b"A", matrix)
    matrix = wire.decode(b"A", encoded)
    packed, pack_ns = timed(d.prepare_public_matrix, matrix)
    sparse, trapdoor_ns = timed(d.prepare_trapdoor, trapdoor)
    sample = {
        "matrix": index, "sha256": digest(encoded), "common_construct_ns": construct_ns,
        "public_pack_ns": pack_ns, "trapdoor_prepare_ns": trapdoor_ns,
    }
    return (matrix, trapdoor, packed, sparse, shifts), sample


def recovery_fields(result):
    return result.secret, result.reduced_cycle, result.homology


def measure(reference, fixture, matrix_index, trial):
    matrix, trapdoor, packed, sparse, shifts = fixture
    z, w, e0, e1 = dgh_input(trial)
    s = d.secret_from_cycle(z, w)
    noises = d.pi(e0), d.pi(e1)
    reverse = bool(trial % 2)
    before, after, forward_old_ns, forward_new_ns = paired(
        reference.forward, d.forward, (matrix, s, *noises), (packed, s, *noises), reverse,
    )
    if before != after:
        raise RuntimeError(f"trial {trial}: forward output mismatch")
    encoded = wire.encode(b"C", (before,))
    (received,) = wire.decode(b"C", encoded)
    old, new, recover_old_ns, recover_new_ns = paired(
        reference.recover, d.recover, (trapdoor, received), (sparse, received), reverse,
    )
    if recovery_fields(old) != recovery_fields(new) or recovery_fields(new) != (
        s, (*s, d.ZERO), d.pi(z)[1:3]
    ):
        raise RuntimeError(f"trial {trial}: recovery output mismatch")
    observed = d.monomial_trapdoor_product(sparse, received)
    if observed != reference.matvec(reference.transpose(trapdoor), received):
        raise RuntimeError(f"trial {trial}: gadget transform mismatch")
    mismatches, max_error = check_observations(observed, s, shifts, e0, e1)
    if mismatches or max_error > wire.M0 * 3 + 4:
        raise RuntimeError(f"trial {trial}: gadget identity or error bound failed")
    return {
        "trial": trial, "matrix": matrix_index, "order": "new,old" if reverse else "old,new",
        "ciphertext_sha256": digest(encoded), "forward_coefficients": len(before) * d.N,
        "gadget_coefficients": len(observed) * d.N, "secret_coefficients": len(s) * d.N,
        "homology_coefficients": len(new.homology) * d.N, "max_abs_E": max_error,
        "forward_old_ns": forward_old_ns, "forward_cached_ns": forward_new_ns,
        "recover_old_ns": recover_old_ns, "recover_monomial_ns": recover_new_ns,
    }


def write_json(path, result):
    path.write_text(json.dumps(result, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new directory for raw results")
    out = parser.parse_args().output
    out.mkdir(parents=True)
    sources = sorted(HERE.glob("*.py"))
    paths = [str(path.relative_to(ROOT)) for path in sources]
    git("diff", "--exit-code", "HEAD", "--", *paths)
    git("ls-files", "--error-unmatch", "--", *paths)
    reference, reference_hash = load_reference()
    write_json(out / "environment.json", {
        "before_commit": BASELINE, "before_dgh_rrt_sha256": reference_hash,
        "after_commit": git("rev-parse", "HEAD").decode().strip(),
        "source_sha256": {name: digest(path.read_bytes()) for name, path in zip(paths, sources, strict=True)},
        "python": sys.version, "os": platform.freedesktop_os_release()["PRETTY_NAME"],
        "platform": platform.platform(), "clock": "perf_counter_ns", "gc_enabled": gc.isenabled(),
        "cpu_affinity": sorted(os.sched_getaffinity(0)),
        "cpu": next(line.partition(":")[2].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                    if line.startswith(("model name", "Hardware"))),
        "argv": sys.argv, "matrix_count": MATRIX_COUNT, "inputs_per_matrix": INPUTS_PER_MATRIX,
        "fixture_seed": SEED, "warmup_trial": -1,
    })
    warm, _ = prepare_fixture(reference, -1)
    write_json(out / "warmup.json", measure(reference, warm, -1, -1))
    preparations, trials = [], []
    with (out / "preparation.jsonl").open("x", buffering=1) as prep_log, \
            (out / "trials.jsonl").open("x", buffering=1) as trial_log:
        for i in range(MATRIX_COUNT):
            fixture, preparation = prepare_fixture(reference, i)
            preparations.append(preparation)
            prep_log.write(json.dumps(preparation) + "\n")
            for j in range(INPUTS_PER_MATRIX):
                trial = measure(reference, fixture, i, i * INPUTS_PER_MATRIX + j)
                trials.append(trial)
                trial_log.write(json.dumps(trial) + "\n")
    summary = {
        "passed": len(trials), "mismatches": 0, "max_abs_E": max(row["max_abs_E"] for row in trials),
        "compared_coefficients": {key: sum(row[key] for row in trials) for key in trials[0]
                                  if key.endswith("_coefficients")},
        "median_ns": {key: statistics.median(row[key] for row in rows)
                      for rows in (preparations, trials) for key in rows[0] if key.endswith("_ns")},
    }
    write_json(out / "summary.json", summary)
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
