"""Launch the bounded single-host protocol benchmark with temporary test identities."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("source", type=Path)
parser.add_argument("binary", type=Path)
parser.add_argument("--smoke-legacy", type=Path)
args = parser.parse_args()
sys.path.insert(0, str(args.source.resolve() / "protocol_rust"))
from interop import identities

os.umask(0o077)
with tempfile.TemporaryDirectory(prefix="spiral-bench-identity-") as name:
    folder = Path(name)
    if args.smoke_legacy:
        subprocess.run([
            sys.executable, "-B", str(args.source / "protocol_rust/frodo_loopback.py"),
            "--frodo", str(args.binary), "--legacy", str(args.smoke_legacy), "--out", str(folder / "smoke"),
        ], check=True, timeout=90)
    else:
        identities(folder)
        subprocess.run([str(args.binary.resolve()), name], check=True, timeout=240)
