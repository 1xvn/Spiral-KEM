"""Run in a clean candidate checkout. Only the two new TLS restore children are interrupted."""
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import serialization

sys.path.insert(0, str(Path(__file__).resolve().parent))
from readback import PIN, STOPS, check, check_trace, digest, require

if not __debug__ or os.geteuid() == 0 or len(sys.argv) != 3:
    raise SystemExit("Use a non-root account: python3 -I -B drill.py ELF NEW_TRACE_DIRECTORY")
require(subprocess.check_output(["git", "rev-parse", "HEAD"]).decode().strip() == PIN
        and not subprocess.check_output(["git", "status", "--porcelain"]), "candidate checkout")
sys.path.insert(0, str(Path.cwd() / "protocol_rust"))
import key_recovery_tests as recovery

os.umask(0o077)
binary = Path(sys.argv[1]).resolve(strict=True)
traces = Path(sys.argv[2]).resolve()
traces.mkdir(mode=0o700)
recovery.BINARY = recovery.keyops.BINARY = binary
result = dict(candidate=PIN, elf_sha256=digest(binary.read_bytes()), exits=[], interruptions=[])


class Interrupted(recovery.KeyRecovery):
    def invoke(self, arguments, **options):
        completed = super().invoke(arguments, **options)
        self.assertEqual(Path(completed.args[0]), binary)
        result["exits"].append([arguments[0], completed.returncode])
        if arguments[0] == "client":
            self.client = self.decode_report(completed.stdout)
        return completed

    def start_server(self):
        self.assertEqual(self.folder, self.fresh)
        process, port = super().start_server()
        running = Path(f"/proc/{process.pid}/exe")
        self.assertTrue(binary.samefile(running))
        self.running = digest(running.read_bytes())
        return process, port

    def finish_server(self, process):
        self.server = super().finish_server(process)
        result["exits"].append(["server", process.returncode])
        return self.server

    def stop_restore(self, stop, injection):
        folder = self.private_directory(stop)
        auth = folder / "auth.bin"
        original = self.restore("auth", auth, self.key, self.backups / "auth", self.approved["auth"])
        ino = auth.stat().st_ino
        trace = traces / (stop + ".trace")
        args = self.restore_arguments("tls", folder / "key.pem", self.key,
                                      self.backups / "tls", self.approved["tls"])
        completed = subprocess.run([
            "strace", "-qq", "-yy", "-e", "trace=fsync,renameat2,unlinkat", "-e",
            "inject=" + injection, "-o", str(trace), str(binary), *map(str, args),
        ], capture_output=True, timeout=recovery.keyops.WATCHDOG_SECONDS)
        raw = trace.read_bytes()
        self.audit_output(completed.stdout + completed.stderr, raw)
        self.assertEqual(completed.returncode, -signal.SIGKILL)
        self.assertFalse(completed.stdout or completed.stderr, "unexpected restore output")
        parent, temp = check_trace(raw, stop)
        self.assertEqual(parent, folder)
        tls = folder / (temp if stop == "rename" else "key.pem")
        self.assertEqual(set(folder.iterdir()), {auth, tls})
        self.assert_private_file(auth)
        self.assertEqual(auth.stat().st_ino, ino)
        self.assertTrue(auth.read_bytes() == original, "first role changed")
        self.assert_private_blob(tls, self.pem_size)
        observed = {"auth": self.public_fingerprint("auth", auth.read_bytes()),
                    "tls": self.public_fingerprint("tls", tls.read_bytes())}
        self.assertEqual(observed, self.approved)
        events = ["file fsync = 0"]
        events += ["NOREPLACE = ?"] if stop == "rename" else ["NOREPLACE = 0", "parent fsync = ?"]
        result["interruptions"].append(dict(
            stop=stop, injection=injection, returncode=completed.returncode,
            stdout_bytes=len(completed.stdout), stderr_bytes=len(completed.stderr),
            trace_sha256=digest(raw), events=events + ["SIGKILL"],
            entries=["auth.bin", "TEMP" if tls.name == temp else tls.name],
            private_files=True, auth_unchanged=True, fingerprints=observed, activated=False))

    def test_interrupted_pair(self):
        self.root = self.folder
        source, public = self.generation("source")
        cert = x509.load_pem_x509_certificate((source / "cert.pem").read_bytes())
        self.approved = {
            "auth": digest(bytes.fromhex(public["public_key_hex"])),
            "tls": digest(cert.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)),
        }
        result["approved"] = self.approved
        self.pem_size = (source / "key.pem").stat().st_size
        with self.in_folder(self.private_directory("custody")):
            self.key = self.recovery_key()
        self.backups = self.private_directory("archives")
        roles = {"auth": "auth.bin", "tls": "key.pem"}
        for role, name in roles.items():
            self.backup(role, source / name, self.key, self.backups / role, self.approved[role])
            (source / name).unlink()
        for stop, injection in STOPS.items():
            self.stop_restore(stop, injection)

        self.fresh = self.private_directory("fresh")
        recovered = {}
        for role, name in roles.items():
            raw = self.restore(role, self.fresh / name, self.key, self.backups / role,
                               self.approved[role])
            recovered[role] = self.public_fingerprint(role, raw)
        self.assertEqual(recovered, self.approved)
        for name in ("ca.pem", "cert.pem", "pin.json"):
            shutil.copyfile(source / name, self.fresh / name)
        with patch.object(recovery.interop, "BINARY", binary, create=True):
            self.healthy_generation(self.fresh)
        reports = [self.client, self.server]
        result["fresh"] = dict(
            fingerprints=recovered, server_elf_sha256=self.running, echo_bytes=64,
            authenticated_close=[r["sessions"][0]["authenticated_close"] for r in reports],
            live_keys=[r["kem"]["live_keys"] for r in reports],
            admission_released=self.server["admission_released"],
            auth_key_closed=self.server["auth_key_closed"])


if __name__ == "__main__":
    case = Interrupted("test_interrupted_pair")
    run = unittest.TextTestRunner(verbosity=2).run(case)
    if not run.wasSuccessful() or run.testsRun != 1 or run.skipped:
        raise SystemExit(1)
    result.update(final_elf_sha256=digest(binary.read_bytes()),
                  temporary_tree_removed=not case.root.exists())
    check(result, traces)
    print(json.dumps(result, indent=2))
