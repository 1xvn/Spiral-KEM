"""Run the two-role publication drill from a clean candidate source root."""
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import serialization

pin = "0950ecb629a9da413b40e06450a16a626f4ead3c"
if (os.geteuid() == 0 or len(sys.argv) != 3 or not __debug__ or
        subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip() != pin or
        subprocess.check_output(["git", "status", "--porcelain"])):
    raise SystemExit("From a clean candidate as non-root: python3 -B restore_pair.py WRITER RESTORER")
sys.path.insert(0, str(Path.cwd() / "protocol_rust"))
import key_recovery_tests as recovery

writer, reader = [Path(arg).resolve(strict=True) for arg in sys.argv[1:]]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digests():
    return [sha(path.read_bytes()) for path in (writer, reader)]


class Pair(recovery.KeyRecovery):
    def invoke(self, arguments, **options):
        result = super().invoke(arguments, **options)
        expected = writer if arguments[0].endswith(("-keygen", "-backup")) else reader
        self.assertEqual(Path(result.args[0]), expected)
        print(arguments[0], "exit", result.returncode)
        return result

    def start_server(self):
        process, port = super().start_server()
        self.assertTrue(reader.samefile(f"/proc/{process.pid}/exe"))
        print("live server ELF", sha(Path(f"/proc/{process.pid}/exe").read_bytes()))
        return process, port

    def finish_server(self, process):
        result = super().finish_server(process)
        print("server exit", process.returncode)
        return result

    def test_second_publication(self):
        before = digests()
        self.assertNotEqual(*before)
        print("candidate", pin, "writer", before[0], "restorer", before[1])
        recovery.BINARY = recovery.keyops.BINARY = writer
        source, public = self.generation("approved")
        cert = x509.load_pem_x509_certificate((source / "cert.pem").read_bytes())
        approved = {
            "auth": sha(bytes.fromhex(public["public_key_hex"])),
            "tls": sha(cert.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)),
        }
        roles = {"auth": "auth.bin", "tls": "key.pem"}
        with self.in_folder(self.private_directory("custody")):
            key = self.recovery_key()
        archives = self.private_directory("archives")
        for role, name in roles.items():
            self.backup(role, source / name, key, archives / role, approved[role])
            (source / name).unlink()

        recovery.BINARY = recovery.keyops.BINARY = reader
        partial = self.private_directory("inactive")
        auth = partial / "auth.bin"
        data = self.restore("auth", auth, key, archives / "auth", approved["auth"])
        inode = auth.stat().st_ino
        args = self.restore_arguments("tls", partial / "key.pem", key, archives / "tls",
                                      approved["tls"])
        trace = self.folder / "publication.log"
        failed = subprocess.run(
            ["strace", "-qq", "-yy", "-e", "trace=fsync,renameat2,unlinkat",
             "-e", "inject=renameat2:error=EIO:when=1", "-o", str(trace),
             str(reader), *map(str, args)], capture_output=True,
            timeout=recovery.keyops.WATCHDOG_SECONDS)
        self.assert_failed(failed, "tls-restore")
        self.assertEqual(failed.returncode, 1)
        raw = trace.read_bytes()
        self.audit_output(raw, b"")
        # Bind the sync, failed NOREPLACE and cleanup to the same temporary name.
        parent = re.escape(bytes(partial))
        pattern = (
            rb'fsync\(\d+<' + parent + rb'/(\.spiral-key-[0-9a-f]+\.tmp)>\) += 0\n'
            rb'renameat2\((\d+<' + parent + rb'>), "\1", \2, "key.pem", RENAME_NOREPLACE\)'
            rb' += -1 EIO [^\n]*\(INJECTED\)\n'
            rb'unlinkat\(\2, "\1", 0\) += 0\n')
        self.assertIsNotNone(re.fullmatch(pattern, raw), "unexpected publication trace")
        print("tls-restore exit", failed.returncode, "trace SHA-256", sha(raw))
        reduced = raw.replace(bytes(partial), b"INACTIVE")
        print(re.sub(rb"\.spiral-key-[0-9a-f]+\.tmp", b"TEMP", reduced).decode(), end="")
        self.assertEqual(list(partial.iterdir()), [auth])
        self.assert_private_file(auth)
        self.assertEqual(auth.stat().st_ino, inode)
        self.assertTrue(auth.read_bytes() == data, "the first role changed")
        self.assertEqual(self.public_fingerprint("auth", data), approved["auth"])
        print("inactive directory contains only the unchanged approved auth file")

        fresh = self.private_directory("fresh")
        for role, name in roles.items():
            raw = self.restore(role, fresh / name, key, archives / role, approved[role])
            self.assertEqual(self.public_fingerprint(role, raw), approved[role])
            print(role, "public fingerprint matched", approved[role])
        for name in ("ca.pem", "cert.pem", "pin.json"):
            shutil.copyfile(source / name, fresh / name)
        with patch.object(recovery.interop, "BINARY", reader, create=True):
            self.healthy_generation(fresh)
        self.assertEqual(digests(), before)
        print("one 64-byte echo, authenticated CLOSE both endpoints, live_keys 0/0, "
              "auth_key_closed and admission_released, ELF digests unchanged")


if __name__ == "__main__":
    unittest.main(argv=sys.argv[:1], defaultTest="Pair.test_second_publication", verbosity=2)
