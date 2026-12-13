"""Reproduce the bounded counter control on Linux with a pinned crate and g++."""
from hashlib import sha256
import json
from pathlib import Path
import platform
import subprocess
import sys
import tarfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[4]
sys.path.insert(0, str(ROOT))
from protocol_rust.fuzzing.record_inputs import seeds

cap = sys.argv[3:] == ["--check-cap"]
crate, out = map(Path, sys.argv[1:3] if cap else sys.argv[1:])
if sha256(crate.read_bytes()).hexdigest() != "5037190e1f70cbeef565bd267599242926f724d3b8a9f510fd7e0b540cfa4404":
    raise ValueError("expected libfuzzer-sys 0.4.10 from Cargo.lock")
out.mkdir()
with tarfile.open(crate) as bundle:
    bundle.extractall(out, filter="data")
src = out / "libfuzzer-sys-0.4.10/libfuzzer"
exe = out / "probe"
flags = ["g++", "-std=c++17", "-O0", "-DNDEBUG", "-pthread"]
subprocess.run([*flags, *sorted(src.glob("*.cpp")), HERE / "probe.cpp", "-o", exe], check=True, timeout=120)
report = {"platform": platform.platform(), "compiler": subprocess.check_output(
    ["g++", "--version"], text=True).splitlines()[0], "flags": flags,
    "binary_sha256": sha256(exe.read_bytes()).hexdigest(), "runs": []}
# Public data/deliver/close programs from the original seed list.
fixtures = {k: bytes.fromhex(v) for k, v in {
    "A": "00000003170d0200000001010000", "B": "01000003170d0200000001010000",
    "C": "01010001170d0200000001010000"}.items()}
if not set(fixtures.values()) <= set(seeds()["record"]):
    raise ValueError("fixture drift")
report["fixtures"] = {k: sha256(v).hexdigest() for k, v in fixtures.items()}
for interval in ((1, 0) if cap else (60, 1)):
    work = out / str(interval)
    (work / "corpus").mkdir(parents=True)
    for k, v in fixtures.items():
        (work / k).write_bytes(v)
    (work / "corpus/A").write_bytes(fixtures["A"])
    cmd = ["../probe", "corpus", "-runs=3", "-max_total_time=4", "-seed=20261107",
           "-max_len=258", "-keep_seed=1", "-mutate_depth=1", "-print_final_stats=1",
           f"-reload={interval}"]
    log = out / f"reload-{interval}.log"
    with log.open("wb") as stream:
        start = time.monotonic()
        result = subprocess.run(cmd, cwd=work, stdout=stream, stderr=subprocess.STDOUT, timeout=4 if cap else 8)
        elapsed = time.monotonic() - start
    raw = log.read_bytes()
    report["runs"].append(dict(argv=cmd, elapsed_seconds=elapsed, exit=result.returncode,
                               log=log.name, sha256=sha256(raw).hexdigest()))
    (out / "probe.json").write_text(json.dumps(report, indent=2) + "\n")
    result.check_returncode()
    lines = raw.decode().splitlines()
    observed = [s.split()[-1] for s in lines if s.startswith("callback ")]
    expected = ["empty", "A", "A"] + (["B", "C"] if interval == 1 else [])
    counts = [int(s.split()[-1]) for s in lines if s.startswith("stat::number_of_executed_units:")]
    if observed[:3] != expected[:3] or sorted(observed[3:]) != expected[3:] or counts != [len(expected)]:
        raise ValueError("unexpected callback trace")
    if cap:
        if elapsed > 4 or not any(s.split()[:2] == ["#2", "INITED"] for s in lines):
            raise ValueError("elapsed time or initialization count outside probe limits")
        if not any(s.split()[:2] == [f"#{len(expected)}", "DONE"] for s in lines):
            raise ValueError("inconsistent final callback count")
    print(interval, observed, counts, result.returncode)
