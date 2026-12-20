"""Read the retained Linux restore drill and its clean build control without starting a server."""
import argparse
from io import BytesIO
from pathlib import Path
import re
import subprocess
import sys
import tarfile

HERE = Path(__file__).resolve().parent
PIN = "0950ecb629a9da413b40e06450a16a626f4ead3c"
SCRIPTS = (("key_ops_tests.py", 120), ("key_recovery_tests.py", 180),
           ("recovery_publication_drill.py", 60))
FILES = ("environment.txt", "runs.txt", "reports.tar.gz", "operations.stderr", "recovery.stderr",
         "drill.stdout", "drill.stderr", "fsync.log", "restore.exit", "restore.stdout", "restore.stderr")
REPORTS = ("operations.json", "operations.stdout", "recovery.json", "recovery.stdout")
STAGES = b"""directory_sync_eio: restore failed; auth present, TLS absent; no-replace retry rejected
retired_auth: rejected under the approved generation fingerprint
fresh_generation: both roles restored; echo and authenticated close verified
revoked_pin: connection rejected before client KEM; no fallback attempted
"""
TRACE = re.compile(
    rb"fsync\([0-9]+<(/tmp/spiral-publication\.[A-Za-z0-9]+/fixtures/spiral-key-ops-[\w-]+/uncertain)"
    rb"/\.spiral-key-[0-9a-f]+\.tmp>\) += 0\n"
    rb"fsync\([0-9]+<\1>\) += -1 EIO \(Input/output error\) \(INJECTED\)\n"
)


def read_run(folder, ci):
    files = {}
    for name in FILES:
        path = folder / name
        ci.require(path.is_file() and not path.is_symlink(), name)
        files[name] = path.read_bytes()
    expected = "".join(f"{ci.sha(data)}  {name}\n" for name, data in files.items())
    ci.require((folder / "SHA256SUMS").read_bytes() == expected.encode(), "run manifest")
    with tarfile.open(fileobj=BytesIO(files["reports.tar.gz"]), mode="r:gz") as archive:
        ci.require(archive.getnames() == list(REPORTS), "report inventory")
        for member in archive:
            ci.require(member.isfile() and 0 < member.size < 256 * 1024, "report type/size")
            files[member.name] = archive.extractfile(member).read()
    return files


def verify(files, ci, tree, hashes, sources):
    env = ci.lines(files["environment.txt"])
    ci.require(len(env) == 12 and env[:2] == [PIN, tree], "source revision")
    elf, label = env[2].split("  ")
    ci.require(label == "spiral-lab" and re.fullmatch("[0-9a-f]{64}", elf), "ELF digest")
    ci.exact(env[3:7], hashes, "lock or script hash")
    system, release, machine = env[7].split()
    ci.require(system == "Linux" and env[8].startswith("Python 3.12.") and
               env[9].startswith("strace -- version ") and env[10].startswith("filesystem=") and
               re.fullmatch("euid=[1-9][0-9]*", env[11]), "environment")
    uid = int(env[11].split("=")[1])
    rows = [f"{script} {limit} 0 {elf} {elf}" for script, limit in SCRIPTS]
    ci.exact(ci.lines(files["runs.txt"]), rows, "script, budget, exit or ELF drift")
    for label, count, script in (("operations", 11, "key_ops_tests.py"),
                                 ("recovery", 20, "key_recovery_tests.py")):
        suite = "rust-key-" + label
        ci.unittest_result(files[label + ".stderr"], count, suite=suite)
        raw = files[label + ".json"]
        ci.structured_result(raw, count, elf, files[label + ".stdout"], suite)
        report = ci.strict_json(raw)
        ci.exact(ci.strict_json(files[label + ".stdout"]), report, "JSON and stdout")
        ci.exact(report["schema"], "spiral-" + suite + "/v1", "schema")
        ci.exact(report["effective_uid"], uid, "test user")
        ci.exact([report["platform"][k] for k in ("system", "release", "machine", "node")],
                 [system, release, machine, "redacted"], "platform")
        ci.exact([report["failed_tests"], report["error_tests"]], [[], []], "test failures")
        ci.exact(report["runner_sha256"], sources[label]["protocol_rust/" + script],
                 "runner hash")
        ci.exact(report["source_sha256"], sources[label], "source inventory")
        if label == "recovery":
            ci.require(report["foreign_owner_checks_exercised"] is False, "owner scope")
            for when in ("before", "after"):
                ci.exact(report["source_sha256_" + when], sources[label], "recovery sources")
                ci.exact(report["binary_sha256_" + when], elf, "recovery binary")
    ci.exact(ci.unittest_result(files["drill.stderr"], 1),
             ["__main__.PublicationDrill.test_directory_sync_failure_quarantines_partial_generation"],
             "drill identity")
    ci.require(TRACE.fullmatch(files["fsync.log"]), "file and parent fsync sequence")
    ci.require(files["restore.exit"] == b"1\n" and files["restore.stderr"] == b"Error: Transport\n"
               and files["restore.stdout"] == b'{"operation":"auth-restore","status":"failed"}\n',
               "injected restore result")
    ci.require(files["drill.stdout"] == STAGES, "drill stages")
    return elf


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--local", type=Path, help="check one fresh capture instead of both saved runs")
    args = parser.parse_args()
    src = args.candidate.resolve()

    def git(*cmd):
        return subprocess.check_output(["git", "-C", src, *cmd], text=True).strip()

    if git("rev-parse", "HEAD") != PIN or git("status", "--porcelain"):
        parser.error("expected the clean candidate checkout at " + PIN)
    sys.path[:0] = [str(src / "ci"), str(src)]
    import evidence as ci
    from protocol_rust.fuzzing.campaign import source_names

    names = set(source_names()) | {"protocol_rust/key_ops_tests.py"}
    operations = {p: ci.sha((src / p).read_bytes()) for p in names if "target" not in Path(p).parts}
    extra = {"protocol_rust/key_recovery_tests.py", "protocol_rust/interop.py",
             "protocol_v01/requirements.txt", "code/opt2/spiral_kem_toy_v031_opt2.py"}
    extra.update(str(p.relative_to(src)) for p in (src / "protocol_v01").glob("*.py"))
    recovery = operations | {p: ci.sha((src / p).read_bytes()) for p in extra}
    ci.require((len(operations), len(recovery)) == (197, 208), "unexpected source inventory")
    hashes = [f"{ci.sha((src / 'protocol_rust' / p).read_bytes())}  protocol_rust/{p}"
              for p in ["Cargo.lock"] + [s for s, _ in SCRIPTS]]
    context = (ci, git("rev-parse", "HEAD^{tree}"), hashes, dict(operations=operations, recovery=recovery))
    print("Candidate", PIN, "with 197 operations and 208 recovery source files")
    if args.local:
        print("Local capture verified", verify(read_run(args.local, ci), *context))
        return

    memory = ci.strict_json((HERE.parent / "memory-0950ecb/summary.json").read_bytes())
    retained = read_run(HERE / "retained", ci)
    old = verify(retained, *context)
    ci.require(memory["source"] == PIN and memory["binary_sha256"]["spiral-lab"] == old,
               "retained release hash")
    new = verify(read_run(HERE / "rebuilt", ci), *context)
    ci.require(new != old, "expected a distinct control ELF")
    facts = (HERE / "builds.txt").read_text().splitlines()
    ident = [line.removeprefix("ELF SHA-256 ") for line in facts if line.startswith("ELF SHA-256 ")]
    ci.exact(ident, [old, new], "ELFs differ from build record")
    print("Retained", old)
    print("Rebuilt ", new)
    print("Each passed 11 operations, 20 recovery and 1 publication test. Suite exits 0/0/0.")
    print("Both traces show file sync 0 then injected parent EIO. Restore exit 1.")
    print("Both drills report no replacement, retired key rejection, fresh echo and CLOSE, revoked pin rejection.")

    # Change one input at a time after manifest checks, without writing to the originals.
    for name, changed in (
        ("fsync.log", retained["fsync.log"].splitlines(keepends=True)[0]),
        ("restore.exit", b"0\n"),
        ("drill.stdout", STAGES[:STAGES.index(b"revoked_pin:")]),
        ("drill.stderr", retained["drill.stderr"] + b"FAILED\n"),
        ("runs.txt", retained["runs.txt"].replace(old.encode(), new.encode(), 1)),
        ("recovery.stderr", retained["recovery.stderr"].replace(b"Ran 20", b"Ran 19")),
    ):
        try:
            verify(retained | {name: changed}, *context)
        except ValueError as error:
            print("Rejected", name, "-", error)
        else:
            raise ValueError("accepted altered " + name)


if __name__ == "__main__":
    main()
