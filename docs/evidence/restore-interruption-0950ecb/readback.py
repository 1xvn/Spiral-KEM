"""Check the two process-interruption records. No private key files are inputs."""
import hashlib
import json
from pathlib import Path
import re
import sys

PIN = "0950ecb629a9da413b40e06450a16a626f4ead3c"
STOPS = {"rename": "renameat2:signal=SIGKILL:when=1",
         "parent": "fsync:signal=SIGKILL:when=2"}
ELF = "9f7cad836a5010cd4f20a3b776db194821de526672d9874d04050b07381998d8"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def check_trace(raw, stop):
    # Require identical names and directory FDs before discarding any paths.
    sync = (rb'fsync\(\d+<(?P<dir>/[^<>\n]+)/(?P<tmp>\.spiral-key-[0-9a-f]{32}\.tmp)>\)'
            rb' += 0\n')
    rename = (rb'renameat2\((?P<fd>\d+<(?P=dir)>), "(?P=tmp)", (?P=fd), "key.pem", '
              rb'RENAME_NOREPLACE\) += ')
    where = {"rename": rb'\?', "parent": rb'0\nfsync\((?P=fd)\) += \?'}[stop]
    match = re.fullmatch(sync + rename + where + rb'\n\+\+\+ killed by SIGKILL \+\+\+\n', raw)
    require(match is not None, "unexpected publication or termination sequence")
    return Path(match['dir'].decode()), match['tmp'].decode()


def check(report, traces=None):
    require(report["candidate"] == PIN, "source")
    elf = report["elf_sha256"]
    require(re.fullmatch("[0-9a-f]{64}", elf) and elf == report["final_elf_sha256"], "ELF")
    approved = report["approved"]
    require(set(approved) == {"auth", "tls"} and len(set(approved.values())) == 2 and
            all(re.fullmatch("[0-9a-f]{64}", v) for v in approved.values()), "fingerprints")
    require(report["exits"] == [[op, 0] for op in (
        "recovery-keygen", "auth-backup", "tls-backup", "auth-restore", "auth-restore",
        "auth-restore", "tls-restore", "client", "server")], "normal command exits")
    require([r["stop"] for r in report["interruptions"]] == list(STOPS), "cases")
    seen = set()
    for r in report["interruptions"]:
        stop = r["stop"]
        require(r["injection"] == STOPS[stop] and r["returncode"] == -9 and
                r["stdout_bytes"] == r["stderr_bytes"] == 0, "unexpected process result")
        require(r["fingerprints"] == approved and r["auth_unchanged"] is True, "identity")
        require(r["entries"] == ["auth.bin", "TEMP" if stop == "rename" else "key.pem"]
                and r["private_files"] is True and r["activated"] is False, "inactive state")
        expected = ["file fsync = 0", "NOREPLACE = ?"] if stop == "rename" else [
            "file fsync = 0", "NOREPLACE = 0", "parent fsync = ?"]
        require(r["events"] == expected + ["SIGKILL"], "observation order")
        sha = r["trace_sha256"]
        require(re.fullmatch("[0-9a-f]{64}", sha) and sha not in seen, "trace identity")
        seen.add(sha)
        if traces is not None:
            raw = (traces / (stop + ".trace")).read_bytes()
            require(digest(raw) == sha, "trace digest")
            directory, _ = check_trace(raw, stop)
            require(directory.name == stop, "trace directory")
    require(report["fresh"] == dict(fingerprints=approved, server_elf_sha256=elf,
            echo_bytes=64, authenticated_close=[True, True], live_keys=[0, 0],
            admission_released=True, auth_key_closed=True), "fresh health check")
    require(report["temporary_tree_removed"] is True, "cleanup")


if __name__ == "__main__":
    if len(sys.argv) not in (1, 2):
        raise SystemExit("readback.py [directory-of-original-traces]")
    record = json.loads(Path(__file__).with_name("observation.json").read_bytes())
    require(record["elf_sha256"] == ELF, "archived ELF")
    check(record, Path(sys.argv[1]) if len(sys.argv) == 2 else None)
    print("Two inactive directories. Fresh restore, 64-byte echo, authenticated CLOSE, live keys 0/0.")
