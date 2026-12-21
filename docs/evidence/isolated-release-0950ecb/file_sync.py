"""Run from the pinned candidate root with a disposable auth identity."""
import hashlib
from pathlib import Path
import re
import subprocess
import sys
import unittest

root = Path.cwd()
pin = "0950ecb629a9da413b40e06450a16a626f4ead3c"
if subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip() != pin:
    raise SystemExit("Wrong checkout")
sys.path.insert(0, str(root / "protocol_rust"))
import key_recovery_tests as recovery

binary = root / "protocol_rust/target/release/spiral-lab"
recovery.BINARY = recovery.keyops.BINARY = binary


class FileSync(recovery.KeyRecovery):
    def test_file_sync_before_publication(self):
        source, public = self.generation("approved")
        fingerprint = hashlib.sha256(bytes.fromhex(public["public_key_hex"])).hexdigest()
        with self.in_folder(self.private_directory("custody")):
            key = self.recovery_key()
        backup = self.private_directory("archive") / "auth"
        self.backup("auth", source / "auth.bin", key, backup, fingerprint)
        dest = self.private_directory("inactive")
        path = dest / "auth.bin"
        trace = self.folder / "sync.log"
        args = self.restore_arguments("auth", path, key, backup, fingerprint)
        run = subprocess.run(
            ["strace", "-qq", "-yy", "-e", "trace=fsync", "-e",
             "inject=fsync:error=EIO:when=1", "-o", str(trace), str(binary), *map(str, args)],
            capture_output=True, timeout=recovery.keyops.WATCHDOG_SECONDS)
        self.assert_failed(run, "auth-restore")
        self.assertEqual(run.returncode, 1)
        calls = trace.read_bytes()
        self.audit_output(calls, b"")
        self.assertRegex(calls, rb"^fsync\(\d+<" + re.escape(bytes(dest)) +
                         rb"/\.spiral-key-[0-9a-f]+\.tmp>\)\s+= -1 EIO .*\(INJECTED\)\n$")
        self.assertEqual(list(dest.iterdir()), [])
        print("temporary file fsync EIO, restore exit 1, directory empty")
        self.restore("auth", path, key, backup, fingerprint)
        self.assertEqual(self.public_fingerprint("auth", path.read_bytes()), fingerprint)
        self.assert_private_file(path)
        self.assertEqual(list(dest.iterdir()), [path])
        print("retry without injection in same directory, approved fingerprint verified")


if __name__ == "__main__":
    print("ELF", hashlib.sha256(binary.read_bytes()).hexdigest())
    unittest.main(defaultTest="FileSync.test_file_sync_before_publication", verbosity=2)
