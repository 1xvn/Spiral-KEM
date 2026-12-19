"""Verify the submitted host records offline. This entry point never starts a drill."""
from copy import deepcopy
from pathlib import Path
from shutil import copyfile
import io
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
ARCHIVE_SHA256 = "73e08ee76a8312a52c4f16fe853309f8a8ae3b4e878f8edd31ddc79d125817a3"


def load_reader(root):
    # Keep the measured runner byte-identical. Reuse the two earlier drills' files.
    for name in ("builds.py", "rollback.py", "limits.json", "evidence.py"):
        copyfile(HERE / "collector" / name, root / name)
    for name in ("restore-0950ecb/restore.py", "rollback-0950ecb/drill.py",
                 "rollback-0950ecb/budget.json", "rollback-0950ecb/new.stdout",
                 "rollback-0950ecb/new.stderr"):
        (root / name).parent.mkdir(exist_ok=True)
        copyfile(HERE.parent / name, root / name)
    sys.path.insert(0, str(root))
    import evidence
    return evidence


def reject(label, check, value):
    try:
        check(value)
    except ValueError as exc:
        print("rejected", label, str(exc))
    else:
        raise ValueError("accepted changed evidence " + label)


def verify(reader, old, new):
    lab = reader.lab
    builds = reader.run.builds
    for slot, checkout in (("old", old), ("new", new)):
        (reader.root / slot).mkdir()
        (reader.root / slot / "src").symlink_to(checkout, target_is_directory=True)
        builds.source(slot)
        pin = builds.pins[slot]
        print(slot, pin["commit"], "matched clean checkout,", pin["files"], "files and Cargo.lock")
    archive = HERE / reader.bundle
    data = archive.read_bytes()
    lab.require(lab.sha(data) == ARCHIVE_SHA256, "unexpected archive")
    # Read only the fixed public inventory, without extracting paths.
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        files = {item.name: tar.extractfile(item).read() for item in tar}
    reader.read_archive(archive, expected=files)
    record = reader.validate(files)
    w, c = record["worker"], record["controller"]
    print("Receipt SHA-256", lab.sha(files[reader.name]))
    print("UTC", record["started_utc"], record["finished_utc"])
    for side in (w, c):
        meta = side["meta"]
        print(meta["role"], "run %.6f s" % (side["finished"] - side["started"]))
        for slot, build in sorted(meta["builds"].items()):
            print(slot, build["path"], build["binary_sha256"], "setup %.6f s" % build["setup_seconds"],
                  "build exit", build["build_exit"], "contracts", build["contracts"], "exit", build["contracts_exit"])
    for label, proc in (("OCI baseline server", w["before"]["server"]),
                        ("OCI baseline client", w["before"]["client"]),
                        ("OCI rejected generation", w["rejected"]),
                        ("OCI reactivated server", w["restart"]),
                        ("WSL fresh client", c["restart"])):
        print(label, "pid", proc["pid"], "exit", proc["exit"],
              "elapsed %.6f s" % (proc["reaped"] - proc["start"]))
        binding = proc["executable"]
        print(" ", binding["path"], binding["sha256"], "auth", binding["auth"], "TLS", binding["tls"])
        if "proc_sha256" in proc:
            print("  live ELF", proc["proc_sha256"])
    print("Failed PID absent at", w["pid_absent_at"], "before restart", w["restart"]["start"])
    print("Host record digests match both readbacks. Controller exit 0.")

    # Exercise semantic checks on copies, independently of file checksums.
    changes = {
        "scope": "local-only",
        "worker.meta.builds.new.commit": "0" * 40,
        "worker.meta.builds.new.binary_sha256": w["elf_after"]["old"],
        "controller.elf_after.new": w["elf_after"]["new"],
        "worker.elf_after.old": w["elf_after"]["new"],
        "worker.before.server.proc_sha256": w["elf_after"]["new"],
        "worker.before.client.executable.path": w["before"]["server"]["executable"]["path"],
        "worker.rejected.executable.source": w["meta"]["builds"]["old"]["commit"],
        "worker.rejected.executable.auth": w["old"]["auth"],
        "worker.restart.executable.tls": w["new"]["tls"],
        "worker.restart.proc_sha256": w["elf_after"]["new"],
        "controller.restart.executable.sha256": w["elf_after"]["new"],
        "controller.forward_verified": False,
        "controller.worker_exit": 1,
        "controller.run_id": "0" * 32,
        "controller.old.ca_pem": w["new"]["ca_pem"],
        "controller.used.pin_json": w["new"]["pin_json"],
        "worker.acknowledged": w["rejected"]["start"],
        "worker.old.revoked": True,
        "worker.fault_mode": "0o600",
        "worker.rejected.exit": 0,
        "worker.rejected.proc_absent": False,
        "worker.rejected.report.kem.executed_jobs": 1,
        "worker.pid_absent_at": w["restart"]["ready_at"],
        "worker.active": "new",
        "worker.active_trust.auth": w["new"]["auth"],
        "worker.restart.owned_loopback": False,
        "worker.restart.exe_matches": False,
        "worker.restart.binding_hash_sha256": w["before"]["server"]["binding_hash_sha256"],
        "controller.restart.payload_bytes": 63,
        "controller.restart.messages": 0,
        "controller.restart.authenticated_close": False,
        "worker.restart.authenticated_close": False,
        "worker.restart.admission_released": False,
        "worker.restart.auth_key_closed": False,
        "worker.restart.live_keys": 1,
        "controller.finished": c["started"] + 151,
    }
    for key, value in changes.items():
        altered = deepcopy(record)
        part = altered
        *path, field = key.split(".")
        for step in path:
            part = part[step]
        lab.require(part[field] != value, "unchanged control")
        part[field] = value
        reject(key, reader.run.validate, altered)
    reject("missing readback", reader.validate, {k: v for k, v in files.items() if k != "readback.json"})
    readback = lab.strict(files["readback.json"])
    readback["worker"]["record_sha256"] = "0" * 64
    updates = {"readback.json": lab.dump(readback), "controller.exit": b"124\n",
               "new.stderr": b"", "new.stdout": b"unexpected readiness\n" + files["new.stdout"],
               reader.name + ".sha256": b""}
    for key, data in updates.items():
        reject(key, reader.validate, {**files, key: data})
    print("Negative controls rejected", len(changes) + len(updates) + 1)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: replay.py CLEAN_OLD_CHECKOUT CLEAN_NEW_CHECKOUT")
    with tempfile.TemporaryDirectory() as directory:
        verify(load_reader(Path(directory)), Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
