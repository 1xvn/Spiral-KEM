"""Run and verify the opt-in Rust Frodo profile on 127.0.0.1."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import time

from interop import NAME, SERVICE, identities


def events(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def one_event(records, **required):
    matches = [row for row in records if all(row.get(k) == v for k, v in required.items())]
    if len(matches) != 1:
        raise ValueError(f"expected exactly one event matching {required}")
    return matches[0]


def pair(out, name, server_args, client_args):
    dest = out / name
    dest.mkdir()
    server_stdout = dest / "server.stdout"
    server_stderr = dest / "server.stderr"
    client_stdout = dest / "client.stdout"
    client_stderr = dest / "client.stderr"
    receipt = {"server_argv": server_args, "client_argv": None, "server_exit": None, "client_exit": None}
    with server_stdout.open("wb") as stdout, server_stderr.open("wb") as stderr:
        server = subprocess.Popen(server_args, stdout=stdout, stderr=stderr)
        try:
            until = time.monotonic() + 7
            while True:
                output = server_stdout.read_text()
                if "\n" in output:
                    port = json.loads(output.splitlines()[0])["listening"]
                    break
                if server.poll() is not None or time.monotonic() >= until:
                    raise RuntimeError("server did not report listening")
                time.sleep(0.02)
            receipt["client_argv"] = client_args(port)
            with client_stdout.open("wb") as cstdout, client_stderr.open("wb") as cstderr:
                client = subprocess.Popen(receipt["client_argv"], stdout=cstdout, stderr=cstderr)
                try:
                    receipt["client_exit"] = client.wait(timeout=18)
                finally:
                    if client.poll() is None:
                        client.kill()
                        receipt["client_exit"] = client.wait(timeout=3)
            receipt["server_exit"] = server.wait(timeout=12)
        finally:
            if server.poll() is None:
                server.kill()
            receipt["server_exit"] = server.wait(timeout=3)
            (dest / "processes.json").write_text(json.dumps(receipt, indent=2) + "\n")
    return receipt, events(server_stdout), events(client_stdout)


def check_frodo(receipt, server, client):
    if receipt["client_exit"] != 0 or receipt["server_exit"] != 0:
        raise ValueError("positive pair did not exit cleanly")
    profile = "0xF103"
    s_session = one_event(server, event="established", role="server", profile=profile)
    c_session = one_event(client, event="established", role="client", profile=profile)
    s_tls = one_event(server, event="tls", version="TLS1.3", name=NAME, alpn="spiral-kem/2-lab")
    c_tls = one_event(client, event="tls", version="TLS1.3", name=NAME, alpn="spiral-kem/2-lab",
                      name_validation="WebPKI_and_exact_DNS_SAN", ca_verified=True)
    if len({s_session["binding_hash"], c_session["binding_hash"], s_tls["binding_hash"], c_tls["binding_hash"]}) != 1:
        raise ValueError("exporter binding evidence differs")
    if s_session["transcript_hash"] != c_session["transcript_hash"]:
        raise ValueError("transcript evidence differs")
    frames = {}
    for kind, sender, receiver, tx, rx, expected_size in [
        ("ClientHello", client, server, "exporter_included", "profile_and_exporter_verified", 147),
        ("ServerHello", server, client, "profile_selected_and_signed", "profile_and_signature_verified", 21707),
        ("ClientKey", client, server, "finished_generated", "finished_verified", 21772),
        ("ServerFinished", server, client, "finished_generated", "finished_verified", 72),
    ]:
        s = one_event(sender, event="handshake_frame", direction="tx", message=kind, validation=tx, profile=profile)
        r = one_event(receiver, event="handshake_frame", direction="rx", message=kind, validation=rx, profile=profile)
        if s["frame_bytes"] != r["frame_bytes"] or s["payload_bytes"] != r["payload_bytes"] or s["frame_bytes"] != expected_size:
            raise ValueError(f"unexpected {kind} size")
        frames[kind] = expected_size
    for role, own, outgoing, incoming in [("server", server, 81, 80), ("client", client, 80, 81)]:
        one_event(own, status="passed", role=role, profile=profile, authenticated_close=True)
        one_event(own, event="data_matched", role=role, plaintext_bytes=incoming-56)
        one_event(own, event="record", direction="tx", message="DATA", frame_bytes=outgoing, verified=True, profile=profile)
        one_event(own, event="record", direction="rx", message="DATA", frame_bytes=incoming, verified=True, profile=profile)
        for direction in ("tx", "rx"):
            one_event(own, event="record", direction=direction, message="CLOSE", frame_bytes=57, verified=True, profile=profile)
    return {"profile": profile, "tls": "TLS1.3", "handshake_frame_bytes": frames,
            "binding_hash": s_session["binding_hash"], "transcript_hash": s_session["transcript_hash"],
            "data_frame_bytes": {"request": 80, "response": 81}, "close_frame_bytes": 57,
            "both_finished_verified": True, "both_authenticated_close": True,
            "exits": {"client": receipt["client_exit"], "server": receipt["server_exit"]}}


def check_tls_rejection(directory, receipt, server, client):
    if receipt["client_exit"] != 1 or receipt["server_exit"] != 1:
        raise ValueError("mismatched pair did not fail closed")
    for side in ("server", "client"):
        if (directory / f"{side}.stderr").read_text().strip() != "Error: Authentication":
            raise ValueError(f"{side} did not report an authentication error")
    for events_for_peer in (server, client):
        one_event(events_for_peer, status="failed")
        if any(row.get("event") in {"tls", "handshake_frame", "established", "record", "data_matched"}
               for row in events_for_peer):
            raise ValueError("mismatched pair advanced past TLS")
    return {"session_established": False, "rejected_at": "TLS", "exits": {"client": 1, "server": 1}}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--frodo", required=True, type=Path)
    parser.add_argument("--legacy", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    args.out.mkdir()
    with tempfile.TemporaryDirectory(prefix="spiral-frodo-credentials.") as private:
        folder = Path(private)
        identities(folder)
        credentials = {name: str(folder / name) for name in ("cert.pem", "key.pem", "auth.bin", "ca.pem", "pin.json")}
        frodo_server = [str(args.frodo.resolve()), "server", credentials["cert.pem"], credentials["key.pem"], credentials["auth.bin"]]
        def frodo_client(port):
            return [str(args.frodo.resolve()), "client", str(port), credentials["ca.pem"], credentials["pin.json"]]

        base = ["--name", NAME, "--service", SERVICE, "--connections", "1", "--messages", "1", "--workers", "1"]
        legacy_server = [str(args.legacy.resolve()), "server", *base, "--port", "0", "--cert", credentials["cert.pem"],
                         "--key", credentials["key.pem"], "--auth", credentials["auth.bin"]]
        def legacy_client(port):
            return [str(args.legacy.resolve()), "client", *base, "--port", str(port), "--ca", credentials["ca.pem"], "--pin", credentials["pin.json"]]

        positive = pair(args.out, "frodo-positive", frodo_server, frodo_client)
        results = {"frodo": check_frodo(*positive)}
        mismatch = "frodo-server-opt2-client"
        mismatched = pair(args.out, mismatch, frodo_server, legacy_client)
        results["frodo_server_opt2_client"] = check_tls_rejection(args.out / mismatch, *mismatched)
        if one_event(mismatched[2], status="failed")["kem"]["executed_jobs"] != 0:
            raise ValueError("legacy client reached KEM in profile mismatch")
        other = folder / "other"
        other.mkdir(mode=0o700)
        identities(other)

        def untrusted_client(port):
            cmd = frodo_client(port)
            cmd[-2] = str(other / "ca.pem")
            return cmd

        trust_test = "frodo-untrusted-ca"
        results["frodo_untrusted_ca"] = check_tls_rejection(
            args.out / trust_test, *pair(args.out, trust_test, frodo_server, untrusted_client)
        )
        receipt, server, client = pair(args.out, "opt2-positive", legacy_server, legacy_client)
        if receipt["client_exit"] != 0 or receipt["server_exit"] != 0:
            raise ValueError("baseline pair failed")
        baseline_server = one_event(server, status="passed", role="server")
        baseline_client = one_event(client, status="passed", role="client")
        s, = baseline_server["sessions"]
        c, = baseline_client["sessions"]
        if not (s["authenticated_close"] and c["authenticated_close"] and s["messages"] == c["messages"] == 1
                and s["transcript_hash"] == c["transcript_hash"] and s["binding_hash"] == c["binding_hash"]):
            raise ValueError("baseline application result differs")
        results["opt2"] = {"profile": "0xF001", "authenticated_close": True, "messages": 1,
                           "exits": {"client": receipt["client_exit"], "server": receipt["server_exit"]}}
    results["binary_sha256"] = {kind: hashlib.sha256(path.read_bytes()).hexdigest()
                                for kind, path in (("frodo", args.frodo), ("opt2", args.legacy))}
    results["status"] = "PASS"
    (args.out / "summary.json").write_text(json.dumps(results, indent=2) + "\n")
    print(json.dumps(results))


if __name__ == "__main__":
    main()
