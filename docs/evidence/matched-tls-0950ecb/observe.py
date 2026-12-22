"""Pair a TLS size control with a normal Spiral echo in one diagnostic ELF."""
from hashlib import sha256
import json
import os
from pathlib import Path
import select
import shlex
import socket
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding

if not __debug__:
    raise SystemExit("Run without -O")
os.umask(0o077)
rust = Path.cwd() / "protocol_rust"
sys.path.insert(0, str(rust))
import interop
from diagnostics.libtest_memory import parse_memcheck

elf = rust / "target/release/examples/matched_tls"
loader = Path(os.environ["LIB"]) / "ld-linux-x86-64.so.2"
vg = Path(os.environ["VG"])
out = Path(sys.argv[1]).resolve()
out.mkdir(mode=0o700)
command = [
    "timeout", "-k", "5s", "75s", str(vg), "--error-exitcode=99",
    "--track-origins=yes", "--leak-check=full", "--show-leak-kinds=all",
    "--errors-for-leak-kinds=definite,possible", "--log-fd=2",
    str(loader), "--library-path", str(loader.parent), str(elf),
]


def digest(p):
    return sha256(p.read_bytes()).hexdigest()


def control(folder, port):
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    t = interop.TLSTransport(sock, interop.context(ca_file=folder / "ca.pem"),
                             server_side=False, server_name=interop.NAME)
    try:
        end = time.monotonic() + 10
        for size, reply in [(146, 980), (1232, 72), (120, 120), (57, 57)]:
            data = b"D" * size
            t.send(data, end)
            expect = data if size == reply else b"P" * reply
            assert t._read(reply, end) == expect
        t.shutdown(end)
    finally:
        t.close()


def trial(index, mode, fixture, cert):
    stem = f"{index}-{mode}"
    log = out / (stem + ".log")
    stdout = out / (stem + ".stdout")
    peer, sends = [], []

    class Observe(interop.TLSTransport):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            c = self.connection
            actual = c.get_peer_certificate().to_cryptography()
            assert actual.public_bytes(Encoding.DER) == cert
            assert isinstance(actual.public_key(), Ed25519PublicKey)
            peer.append([c.get_protocol_version_name(), c.get_cipher_name()])

        def send(self, raw, deadline):
            super().send(raw, deadline)
            sends.append(len(raw))

    args = command + [str(fixture.folder), mode]
    (out / (stem + ".cmd")).write_text(shlex.join(args) + "\n")
    assert digest(elf) == build
    start = time.monotonic_ns()
    with log.open("xb") as err, stdout.open("xb") as capture:
        p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=err)
        try:
            if not select.select([p.stdout], [], [], 45)[0]:
                raise TimeoutError("missing listen port")
            first = p.stdout.readline()
            capture.write(first)
            port = int(first)
            with patch.object(interop, "TLSTransport", Observe):
                if mode == "tls":
                    control(fixture.folder, port)
                else:
                    fixture.py_client(port, count=1, size=64)
        finally:
            # GNU timeout bounds the entire process, including all error paths.
            remainder = p.communicate()[0]
            capture.write(remainder)
            (out / (stem + ".exit")).write_text(str(p.returncode) + "\n")
    elapsed = time.monotonic_ns() - start
    assert digest(elf) == build
    assert remainder == f"complete {mode} active=0 pending=0 live_keys=0\n".encode()
    assert peer == [["TLSv1.3", "TLS_AES_256_GCM_SHA384"]]
    assert sends == [146, 1232, 120, 57]
    stats = parse_memcheck(log.read_text())["summary"]
    assert p.returncode == (99 if stats["errors"] else 0)
    row = dict(run=stem, elf=build, leaf=sha256(cert).hexdigest(), negotiated=peer[0],
               writes=sends, memcheck=p.returncode, elapsed_ns=elapsed, stats=stats,
               log_sha256=digest(log), stdout_sha256=digest(stdout))
    print(json.dumps(row), flush=True)
    return p.returncode


assert subprocess.check_output([vg, "--version"]).strip() == b"valgrind-3.24.0"
build = digest(elf)
with tempfile.TemporaryDirectory() as tmp:
    f = interop.Interop()
    f.folder = Path(tmp)
    f.signing, f.pin = interop.identities(f.folder)
    leaf = x509.load_pem_x509_certificate((f.folder / "cert.pem").read_bytes())
    results = [trial(i, mode, f, leaf.public_bytes(Encoding.DER))
               for i, mode in enumerate(["tls", "spiral", "spiral", "tls"], 1)]
sys.exit(1 if any(results) else 0)
