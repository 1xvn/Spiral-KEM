"""Create a separate offline build tree. Run at the clean preview commit."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tomllib


def insert(path, anchor, extra, *, before=False):
    text = path.read_text()
    if text.count(anchor) != 1:
        raise ValueError(f"ambiguous probe location in {path}")
    path.write_text(text.replace(anchor, extra + anchor if before else anchor + extra))


def prepare(out):
    sha = "0950ecb629a9da413b40e06450a16a626f4ead3c"
    if subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip() != sha:
        raise ValueError("expected the research preview")
    out.mkdir()
    with subprocess.Popen(["git", "archive", sha, "protocol_rust", "native_research",
                           "third_party"], stdout=subprocess.PIPE) as proc:
        with tarfile.open(fileobj=proc.stdout, mode="r|") as archive:
            archive.extractall(out, filter="data")
    if proc.returncode:
        raise ValueError("git archive failed")
    lock = tomllib.loads((out / "protocol_rust/Cargo.lock").read_text())
    cargo = Path(os.getenv("CARGO_HOME", Path.home() / ".cargo"))
    overrides = []
    for name in ("ring", "rustls"):
        pkg, = [p for p in lock["package"] if p["name"] == name]
        crate = f"{name}-{pkg['version']}"
        path, = (cargo / "registry/cache").glob(f"*/{crate}.crate")
        if hashlib.sha256(path.read_bytes()).hexdigest() != pkg["checksum"]:
            raise ValueError(f"crate checksum mismatch for {crate}")
        with tarfile.open(path) as archive:
            archive.extractall(out, filter="data")
        overrides.append(str(out / crate))
    (out / "probe.toml").write_text(f"paths = {json.dumps(overrides)}\n")
    ring, rustls = map(Path, overrides)
    with (ring / "src/lib.rs").open("a") as f:
        f.write("""
#[doc(hidden)]
pub fn tls_probe(step: u32, received: &[u8], computed: &[u8]) {
    extern "C" { fn probe_step(step: u32, r: *const u8, c: *const u8); }
    assert_eq!(received.len(), if matches!(step, 1 | 2) { 16 } else { 0 });
    assert_eq!(computed.len(), if step == 2 { 16 } else { 0 });
    // Only 16-byte slices are queried. Unused pointers are ignored.
    unsafe { probe_step(step, received.as_ptr(), computed.as_ptr()) }
}
""")
    tls = out / "protocol_rust/examples/tls_control.rs"
    insert(tls, "    tls.shutdown().await?;\n", "    ring::tls_probe(0, &[], &[]);\n")
    insert(tls, "    Ok(())\n", "    ring::tls_probe(4, &[], &[]);\n", before=True)
    insert(rustls / "src/crypto/ring/tls13.rs", "        let plain_len = self\n",
           "        super::ring_like::tls_probe(1, &payload[payload.len() - 16..], &[]);\n",
           before=True)
    alg = ring / "src/aead/algorithm.rs"
    insert(alg, "        if bb::verify_slices_are_equal(calculated_tag.as_ref(), "
           "received_tag.as_ref()).is_err() {\n",
           "        crate::tls_probe(2, received_tag.as_ref(), calculated_tag.as_ref());\n",
           before=True)
    insert(alg, "        // `ciphertext_len` is also the plaintext length.\n",
           "        crate::tls_probe(3, &[], &[]);\n", before=True)


if __name__ == "__main__":
    prepare(Path(sys.argv[1]).resolve())
