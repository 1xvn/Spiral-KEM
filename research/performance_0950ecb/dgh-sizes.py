"""Check actual DGR1 bytes against the first untampered timing fixture."""
import hashlib
import json
from pathlib import Path
import sys

source, evidence = map(Path, sys.argv[1:])
sys.path.insert(0, str(source.resolve() / "code/dgh_rrt"))
import dgh_rrt
from experiment import dgh_input, dgh_matrix
import wire

a0, t, _shifts = dgh_matrix(0)
a, _trapdoor = dgh_rrt.public_and_trapdoor(a0, t)
z, w, e0, e1 = dgh_input(0)
c = dgh_rrt.forward(dgh_rrt.prepare_public_matrix(a), dgh_rrt.secret_from_cycle(z, w),
                    dgh_rrt.pi(e0), dgh_rrt.pi(e1))
objects = {"A": wire.encode(b"A", a), "C": wire.encode(b"C", (c,))}
receipt = {name: {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
           for name, data in objects.items()}
first_prep = json.loads((evidence / "preparation.jsonl").read_text().splitlines()[0])
first_trial = json.loads((evidence / "trials.jsonl").read_text().splitlines()[0])
if (receipt["A"]["sha256"] != first_prep["sha256"] or
    receipt["C"]["sha256"] != first_trial["ciphertext_sha256"] or
    tuple(row["bytes"] for row in receipt.values()) != (46088, 15368)):
    raise ValueError("DGR1 bytes differ from measured fixture")
print(json.dumps(receipt, indent=2))
