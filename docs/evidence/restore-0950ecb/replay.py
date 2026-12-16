"""Offline cross-check of the saved lab receipt against a clean candidate checkout."""
from copy import deepcopy
from datetime import datetime
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
RECEIPT = HERE / "Spiral-restored-wsl-oci-0950ecb.json"
RUNNER = "050fbdb8e4d47e6337efe1d58000e0bf97cbfa6ab55e2819d5a472080432292a"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def check(r, runner):
    require(r["scope"] == "wsl-oci", "cross-host scope required")
    runner.validate(r)
    t = r["trust_before"]
    start = datetime.fromisoformat(r["started_utc"]).timestamp()
    end = datetime.fromisoformat(r["finished_utc"]).timestamp()
    require(start < end < t["pin_expiry"], "run or pin expiry time")
    require(r["server_source"]["binary_sha256"] != r["client_source"]["binary_sha256"],
            "expected distinct host builds")
    require(r["server"]["seconds"] <= r["server_wall_s"] and
            max(r["client"]["seconds"], r["server_wall_s"]) <= r["controller_wall_s"],
            "inconsistent elapsed times")

    # Reconstruct the compact, sorted JSON line printed by the pinned Rust CLI.
    # auth-public includes the public key itself, which the receipt omits.
    auth_outputs = []
    for step in r["admin"]:
        op = step["argv"][1]
        if op == "auth-public":
            auth_outputs.append(step["stdout_sha256"])
            continue
        report = {"status": step["status"]}
        if op == "recovery-keygen":
            report["operation"] = op
        else:
            role = op.split("-")[0]
            report["key_kind"] = {"auth": "auth-seed", "tls": "tls-private-key"}[role]
            report["public_key_sha256"] = t[role]
        line = json.dumps(report, separators=(",", ":"), sort_keys=True) + "\n"
        require(sha(line.encode()) == step["stdout_sha256"], op + " output digest")
    require(len(auth_outputs) == 2 and auth_outputs[0] == auth_outputs[1], "auth-public digests")


def main():
    require(sha((HERE / "restore.py").read_bytes()) == RUNNER, "runner checksum")
    sys.path.insert(0, str(HERE))
    import restore

    raw = RECEIPT.read_bytes()
    expected = f"{sha(raw)}  {RECEIPT.name}\n".encode()
    require(RECEIPT.with_suffix(".json.sha256").read_bytes() == expected, "receipt checksum")
    r = restore.strict(raw)
    check(r, restore)
    restore.source(Path(sys.argv[1]).resolve())
    print("PASS", r["scope"], sha(raw))
    print("candidate", restore.PIN, "188 selected files and lock matched")
    print("admin 9/9, reconstructed stdout 7/7, auth-public digest pair matched")
    print("verified echoes 1, bytes each way 64, authenticated CLOSE 2/2, live keys 0/0")

    # Change parsed copies after the checksum check so each rejection tests semantics.
    controls = [
        (("scope",), "local"),
        (("prebackup_acknowledged",), False),
        (("trust_used", "pin_json"), "0" * 64),
        (("trust_used", "ca_pem"), "0" * 64),
        (("admin", 5, "public_key_sha256"), "0" * 64),
        (("admin", 6, "argv", -1), "0" * 64),
        (("admin", 1, "stdout_sha256"), "1" * 64),
        (("admin", 7, "stdout_sha256"), "1" * 64),
        (("admin",), r["admin"][:-1]),
        (("ready", "run_id"), "0" * 32),
        (("server", "argv", 17), "<test>/original/key.pem"),
        (("client", "binding_hash_sha256"), "0" * 64),
        (("client", "messages"), 0),
        (("server", "authenticated_close"), False),
        (("client", "authenticated_close"), False),
        (("server", "live_keys"), 1),
        (("server", "exit"), 1),
        (("controller_wall_s",), 151),
    ]
    for path, value in controls:
        copy = deepcopy(r)
        target = copy
        for field in path[:-1]:
            target = target[field]
        require(target[path[-1]] != value, "unchanged control")
        target[path[-1]] = value
        try:
            check(copy, restore)
        except ValueError as error:
            print("rejected", ".".join(map(str, path)), str(error))
        else:
            raise ValueError(f"accepted changed evidence {path}")
    print("negative controls rejected", len(controls))


if __name__ == "__main__":
    main()
