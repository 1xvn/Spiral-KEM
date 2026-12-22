"""Apply read markers only inside an untracked git archive of the candidate."""
from pathlib import Path
import hashlib
import sys

HERE = Path(__file__).resolve().parent
root = Path(sys.argv[1]).resolve()
if (root / ".git").exists() or (root / "protocol_rust/target").exists():
    raise SystemExit("Use a fresh git archive, never a working tree")
rust = root / "protocol_rust"
for name, expected, old, new, count in [
    ("transport", "8847ca14bd93e301e8ce78ffa1afee1abaad3d30b42b2652fd01a82df6183738", "self.io.read_exact(",
     "ReadProbe(&mut self.io).read_exact(", 2),
    ("channel", "fb6715800a00e58e9e84b7640ffe08e35a145171065a64d330be296efc9d69b4", "read_loop(read, rx,",
     "read_loop(transport::ReadProbe(read), rx,", 1),
]:
    path = rust / "src" / (name + ".rs")
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected or data.count(old.encode()) != count:
        raise SystemExit(f"Unexpected {name} source")
    data = data.replace(old.encode(), new.encode())
    if name == "transport":
        data += (HERE / "transport.inc").read_bytes()
    path.write_bytes(data)
with (rust / "examples/matched_tls.rs").open("xb") as out:
    out.write((HERE / "matched_tls.rs").read_bytes())
