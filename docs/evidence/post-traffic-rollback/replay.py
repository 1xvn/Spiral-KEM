"""Offline verification of one receipt against the earlier two-build archive."""
from copy import deepcopy
from datetime import datetime
from hashlib import sha256
from pathlib import Path
import io
import json
import re
import tarfile

HERE = Path(__file__).resolve().parent
PREVIOUS = HERE.parent / "dual-release-rollback" / "Spiral-dual-rollback-wsl-oci.tar.gz"
PREVIOUS_SHA = "73e08ee76a8312a52c4f16fe853309f8a8ae3b4e878f8edd31ddc79d125817a3"
RECEIPT_SHA = "31bb31e28f25ecc1977725512dfc4424638d54798a78c5c86f55a7ae396997ac"
DRIVER_SHA = "01fb5198338b187b4b2c9b05e2ed7dcd12371076743a2f8a49d189a08c668c0d"
PHASES = ("new", "old")
SESSION = ("session_id_sha256", "binding_hash_sha256", "transcript_hash_sha256")


def require(ok, label):
    if not ok:
        raise ValueError(label)


def digest(data):
    return sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def same(actual, expected, label):
    require(canonical(actual) == canonical(expected), label)


def original():
    data = PREVIOUS.read_bytes()
    require(digest(data) == PREVIOUS_SHA, "previous archive")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        return json.load(archive.extractfile("Spiral-dual-rollback-wsl-oci.json"))


def submitted():
    folder = HERE / "submitted"
    data = (folder / "receipt.json").read_bytes()
    status = (folder / "controller.exit").read_bytes()
    require(digest(data) == RECEIPT_SHA and status == b"0\n", "receipt or controller exit")
    manifest = f"{digest(data)}  receipt.json\n{digest(status)}  controller.exit\n"
    require((folder / "SHA256SUMS").read_bytes() == manifest.encode(), "submitted hashes")
    return json.loads(data)


def check_host(meta, previous, role, arch):
    system = meta["system"]
    require(meta["role"] == role and system["arch"] == arch and system["os"] == "ubuntu"
            and system["version"] == "24.04" and ("microsoft" in system["kernel"].lower()) == (role == "wsl"),
            "platform")
    require(meta["runner"] == DRIVER_SHA and meta["helpers"] == previous["runner"], "collectors")
    require(meta["builds"].keys() == previous["builds"].keys(), "build slots")
    for slot, b in previous["builds"].items():
        fields = ("commit", "tree", "files", "source_sha256", "cargo_lock_sha256", "path", "binary_sha256")
        same(meta["builds"][slot], {k: b[k] for k in fields}, "source or ELF drift")


def check_endpoint(p, role, build, slot, identity, port):
    server = role == "server"
    same(p["executable"], dict(auth=identity["auth"], tls=identity["tls"], method="fd-exec-v1",
                               source=build["commit"], path=build["path"], sha256=build["binary_sha256"]),
         "launch binding")
    cmd = ["spiral-lab", role, "--name", identity["server_name"], "--service", identity["service"],
           "--port", str(port), "--connections", "1", "--messages", "1", "--workers", "1"]
    folder = f"<test>/{slot}/"
    fields = dict(exit=0, status="passed", role=role, messages=1, connections=1, authenticated_close=True,
                  live_keys=0, rejected_jobs=0, executed_jobs=2 if server else 1, proc_absent=True,
                  stderr_sha256=digest(b""))
    if server:
        cmd += ["--cert", folder+"cert.pem", "--key", folder+"key.pem", "--auth", folder+"auth.bin"]
        fields.update(ready=dict(listening=port, loopback_only=True), proc_sha256=build["binary_sha256"],
                      owned_loopback=True, exe_matches=True, admission_released=True, auth_key_closed=True)
        require(p["start"] < p["ready_at"] < p["reaped"] and p["ready_at"]-p["start"] <= 5, "readiness")
    else:
        cmd += ["--payload", "64", "--pipeline", "1", "--ca", folder+"ca.pem", "--pin", folder+"pin.json"]
        fields.update(payload_bytes=64)
    fields["argv"] = cmd
    same({k: p[k] for k in fields}, fields, role + " results")
    require(type(p["pid"]) is int and p["pid"] > 0 and
            0 < p["reaped"]-p["start"] <= (60 if server else 40), "PID or deadline")
    require(all(re.fullmatch("[0-9a-f]{64}", p[k]) and p[k] not in ("0"*64, digest(b""))
                for k in (*SESSION, "stdout_sha256")), "session or stream digest")


def check(r, prior):
    w, s, c = r["worker"], r["worker"]["servers"], r["clients"]
    require(r["scope"] == "wsl-oci" and r["schema"] == "spiral-post-traffic/v1"
            and re.fullmatch("[0-9a-f]{32}", r["run_id"]), "scope")
    same(r["limits"], dict(trials=1, order=list(PHASES), workers=1, connections_per_build=1,
                           echoes_per_connection=1, bytes_each_way=64, total_s=150, remote_s=120,
                           server_s=60, client_s=40, readiness_s=5, fixture_lifetime_s=3600), "plan")
    check_host(w["meta"], prior["worker"]["meta"], "oci", "aarch64")
    check_host(r["meta"], prior["controller"]["meta"], "wsl", "x86_64")
    same(r["ssh_exit"], 0, "SSH exit")
    require(all(flag is True for flag in (r["ssh_gone"], r["forward_verified"], r["cleaned"], w["cleaned"])),
            "forward or cleanup")
    require(type(r["port"]) is int and 0 < r["port"] < 65536, "forward port")
    start, end = (datetime.fromisoformat(r[k]).timestamp() for k in ("started_utc", "finished_utc"))
    require(0 < end-start <= 150 and
            0 < w["finished"]-w["started"] <= r["finished"]-r["started"] <= 150
            and w["finished"]-w["started"] <= 120, "elapsed time")
    ids = w["approved"]
    same(ids, r["cached"], "pre-traffic trust")
    same(ids, r["used"], "trust used")
    require(all(set(t) == set(PHASES) for t in (s, c, ids, w["gone"])), "incomplete phases")
    for key in ("auth", "tls", "pin_json", "ca_pem", "cert_chain", "leaf_der"):
        require(ids["new"][key] != ids["old"][key] and
                all(re.fullmatch("[0-9a-f]{64}", i[key]) for i in ids.values()), "identity separation")
    for slot in PHASES:
        identity = ids[slot]
        require(identity["revoked"] is False and end < identity["pin_expiry"] <= start + 3600 + r["limits"]["total_s"]
                and identity["service"] == "spiral-research" and identity["server_name"] == "spiral-lab.example",
                "identity policy")
        check_endpoint(s[slot], "server", w["meta"]["builds"][slot], slot, identity, 39401)
        check_endpoint(c[slot], "client", r["meta"]["builds"]["new"], slot, identity, r["port"])
        require(all(s[slot][k] == c[slot][k] for k in SESSION), "unpaired session")
    require(all(s["new"][k] != s["old"][k] for k in SESSION), "session reuse")
    # Only compare timestamps taken on the same host.
    require(w["started"] < w["acknowledged"] < s["new"]["start"] < s["new"]["reaped"]
            <= w["gone"]["new"] < s["old"]["start"] < s["old"]["reaped"]
            <= w["gone"]["old"] < w["finished"], "server sequence")
    require(r["started"] < r["stored"] < c["new"]["start"] < c["new"]["reaped"]
            < c["old"]["start"] < c["old"]["reaped"] < r["finished"], "client sequence")
    require(w["readback"] == digest(canonical(s)) and r["readback"] == digest(canonical(c)), "readback")


def controls(record, prior):
    changes = {
        "worker.servers.new.exit": 1, "worker.servers.new.proc_absent": False,
        "worker.servers.old.proc_sha256": record["worker"]["servers"]["new"]["proc_sha256"],
        "worker.servers.new.admission_released": False, "worker.servers.old.auth_key_closed": False,
        "worker.servers.old.live_keys": 1, "clients.new.payload_bytes": 63, "clients.old.messages": 0,
        "clients.new.authenticated_close": False, "worker.servers.old.authenticated_close": False,
        "clients.new.transcript_hash_sha256": "a"*64, "used.old.auth": record["used"]["new"]["auth"],
        "worker.gone.new": record["worker"]["servers"]["old"]["start"], "stored": record["finished"],
        "finished": record["started"]+151, "ssh_exit": 1, "forward_verified": False,
        "worker.cleaned": False, "clients.old": None, "readback": "0"*64,
    }
    for path, value in changes.items():
        changed = deepcopy(record)
        target = changed
        *steps, key = path.split(".")
        for step in steps:
            target = target[step]
        if value is None:
            del target[key]
        else:
            target[key] = value
        # Recompute host digests so semantic checks must reject the altered observations.
        if path != "readback":
            changed["worker"]["readback"] = digest(canonical(changed["worker"]["servers"]))
            changed["readback"] = digest(canonical(changed["clients"]))
        try:
            check(changed, prior)
        except ValueError as exc:
            print("Rejected", path, "-", exc)
        else:
            raise ValueError("accepted changed record " + path)
    print("Rejected controls", len(changes))


if __name__ == "__main__":
    record, baseline = submitted(), original()
    check(record, baseline)
    print("Matched receipt", RECEIPT_SHA, "controller and SSH exits 0")
    print("Run", record["run_id"], record["started_utc"], record["finished_utc"])
    worker = record["worker"]
    for host in (worker, record):
        print(host["meta"]["role"], "elapsed %.6f s" % (host["finished"]-host["started"]), host["readback"])
    for phase in PHASES:
        identity = worker["approved"][phase]
        print(phase, "auth", identity["auth"], "TLS", identity["tls"])
        for proc in (worker["servers"][phase], record["clients"][phase]):
            exe = proc["executable"]
            print(proc["role"], proc["pid"], exe["source"], exe["path"], exe["sha256"],
                  "exit", proc["exit"], "elapsed %.6f s" % (proc["reaped"]-proc["start"]))
        print("Verified one 64-byte echo, paired CLOSE, zero live keys. Listener gone at", worker["gone"][phase])
    controls(record, baseline)
