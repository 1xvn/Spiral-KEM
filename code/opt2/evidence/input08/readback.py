"""Read only the six pinned #56 push archives. Never execute archived commands."""
from collections import Counter
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import tarfile
import zipfile

HERE = Path(__file__).resolve().parent
COMMIT = "912520aad978b53f5e16df47d2479518ecc9e543"
TARGETS = {"py": ["frame", "hello", "kem_pk", "kem_ct", "records"],
           "c": ["ct"], "parse": ["frame", "hello"], "rec": ["record"]}
OPS = ("data", "close", "deliver", "mutate", "craft", "raw")


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def archive(path, expected):
    raw = path.read_bytes()
    require(sha(raw) == expected, path)
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        if path.stem in ("py", "func"):
            return {p: z.read(p) for p in z.namelist()}
        [name] = z.namelist()
        with tarfile.open(fileobj=io.BytesIO(z.read(name)), mode="r:gz") as tar:
            files = {p.name.split("/", 1)[1]: tar.extractfile(p).read() for p in tar if p.isfile()}
    hashes = json.loads(files.pop("SHA256.json"))
    require(hashes == {k: sha(v) for k, v in files.items()}, "internal digest list")
    return files


def engine(log, entry, exit_field):
    rc = entry[exit_field]
    require(type(rc) is int and rc == 0 and entry["status"] == "passed"
            and not any(entry.get(k) for k in ("process_timeout", "timed_out", "timeout")),
            "engine exit")
    require(not re.search(r"(?i)timeout|timed out|panicked|runtime error:|ERROR:", log), "diagnostic")

    def count(pattern):
        [value] = re.findall(pattern, log, re.M)
        return int(value)

    initial = count(r"^#(\d+)\s+INITED\s+cov:")
    actual = count(r"^stat::number_of_executed_units:\s*(\d+)$")
    require(0 < initial < actual == count(r"^#(\d+)\s+DONE\s+cov:")
            == count(r"^Done (\d+) runs in "), "no search or inconsistent completion")
    fb = entry["feedback"]
    require((initial, actual) == (fb["initialization_executed"], fb["executed"]), "feedback")
    return {"executed": actual, "init": initial, "engine_exit": rc,
            "done_seconds": count(r"^Done \d+ runs in (\d+) second")}


def replay(files, prefix, kind, corpus, diff):
    manifest = json.loads(files[prefix + "corpus-manifest.json"])
    flag = "canonical" if kind == "c" else "accepted"
    by_hash = {}
    for item in manifest:
        data = corpus[item["file"]]
        require(len(data) == item["bytes"] and sha(data) == item["sha256"], "corpus identity")
        by_hash[sha(data)] = item[flag]
    batches = sorted(p for p in files if re.fullmatch(prefix + r"replay/batch-\d{4}\.log", p))
    seen, ops = Counter(), Counter()
    for path in batches:
        require(not files[path[:-4] + ".stderr.log"], "replay stderr")
        for line in files[path].splitlines():
            row = json.loads(line)
            if kind == "c":
                digest, ok = row["sha256"], row[flag]
                require(row["status"] == (0 if ok else 1), "C status")
            else:
                data = corpus[prefix + "corpus/" + Path(row["file"]).name]
                digest, ok = sha(data), row["result"][flag]
                if kind == "rec":
                    steps = row["result"]["steps"]
                    program = data[2:258]
                    expected = [OPS[program[i] % 6] for i in range(0, len(program) - 3, 4)]
                    require([s["op"] for s in steps] == expected, "record op sequence")
                    require(all(s["result"]["ok"] for s in steps) is ok, "record outcome")
                    ops.update(expected)
            require(by_hash[digest] is ok, "replay outcome")
            seen[digest] += 1
    n = len(corpus)
    require(n == len(manifest) == len(by_hash) and seen == Counter(map(sha, corpus.values())),
            "replay multiplicity")
    require(diff["status"] == "passed" and not diff["mismatches"]
            and 0 < n == diff["checked_files"] == diff["expected_files"], "differential")
    yes, no = ("canonical", "malformed") if kind == "c" else ("accepted", "rejected")
    require(sum(by_hash.values()) == diff[yes + "_checked"] == n - diff[no + "_checked"], "classes")
    return {"batches": len(batches), "replayed": seen.total(), yes: sum(by_hash.values()), no: n - sum(by_hash.values()),
            **({"steps": ops.total(), "ops": ops} if kind == "rec" else {})}


def read(kind, files):
    if kind == "func":
        r = json.loads(files["receipt.json"])
        require(r["commit"] == COMMIT and r["outcome"] == "success" and "native-kem" in r["checks"],
                "receipt")
        return {"receipt_checks": len(r["checks"])}
    r = json.loads(files["result.json"])
    require(r["status"] == "passed" and r["elapsed_seconds"] > 0 and r["source_sha256"]
            and not r.get("process_timeout") and not r.get("timed_out"), "report")
    for name, digest in r["source_sha256"].items():
        require(sha((HERE.parents[3] / name).read_bytes()) == digest, name)
    out = {"sources": len(r["source_sha256"]), "elapsed_seconds": r["elapsed_seconds"]}
    if kind != "py":
        require(r["commit"] == COMMIT and r["sources_match_head"] and r["sources_unchanged_during_run"],
                "source")
        commands = {x["name"]: x["argv"] for x in r["commands"]}
        require(len(commands) == len(r["commands"]) > 0 and
                all(args and name + ".log" in files for name, args in commands.items()), "commands")
        out["commands"] = len(commands)
        if kind == "life":
            return dict(out, cases=r["case_counts"])
    if kind in ("parse", "rec"):
        trace = r["coverage"]["trace"]
        raw = files["rustc-invocations.jsonl"]
        require(r["coverage"]["status"] == "verified" and sha(raw) == trace["sha256"]
                and len(raw.splitlines()) == trace["invocations"] and trace["instrumented_invocations"] > 0,
                "compiler trace")
    entries = [r] if kind == "c" else r["targets"]
    names = ["ct"] if kind == "c" else [e["name"] for e in entries]
    require(names == TARGETS[kind], "target list")
    if kind == "py":
        out["commands"] = len(entries)
    for name, entry in zip(names, entries):
        pre = "" if kind == "c" else name + "/"
        log = files[pre + "engine.log"]
        if kind == "py":
            meta = json.loads(files[pre + "instrumentation.json"])
            require(sha(log) == entry["engine_log_sha256"] and meta["target"] == name and
                    meta["instrumentation_count"] == entry["instrumentation_count"] > 0, "Python trace")
            args = entry["command"]
        else:
            args = commands[pre + "engine"]
        requested = r["requested_runs" if kind == "c" else "requested_runs_per_target"]
        require(requested > 0 and f"-runs={requested}" in args, "requested runs")
        corpus = {p: b for p, b in files.items() if p.startswith(pre + "corpus/")}
        require(len(corpus) == entry["final_corpus_files"] > 0, "saved files")
        metrics = engine(log.decode(), entry, "exit" if kind == "py" else "engine_exit")
        metrics.update(requested=requested, saved=len(corpus), replayed=None, engine_mutations=None)
        if kind != "py":
            metrics.update(replay(files, pre, kind, corpus, entry["differential"]))
        out[name] = metrics
    return out


if __name__ == "__main__":
    hashes = (HERE / "SHA256SUMS").read_text().splitlines()
    reports = {}
    for line in hashes:
        digest, filename = line.split()
        path = Path(sys.argv[1]) / filename
        reports[path.stem] = read(path.stem, archive(path, digest))
    require(set(reports) == set(TARGETS) | {"life", "func"}, "missing archive")
    print(json.dumps(reports, indent=2))
