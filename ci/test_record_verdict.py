"""Exercise the actual campaign CLI and receipt with synthetic subprocess results."""
import json
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

FIXTURES = Path(__file__).resolve().parents[1] / "code/opt2/evidence/input08/record_verdict"


def fixture_campaign(case, out):
    # Use the checkout under test, including when comparing to a previous revision.
    sys.path.insert(0, str(Path.cwd()))
    from protocol_rust.fuzzing import campaign, record_inputs

    real_run = subprocess.run

    def process(cmd, **kwargs):
        exe = Path(cmd[0]).name
        if exe == "rustc":
            text = (f"release: {campaign.RUSTC_RELEASE}\ncommit-hash: {campaign.RUSTC_COMMIT}\n"
                    f"host: {platform.machine()}-unknown-linux-gnu\n")
        elif exe == "cargo":
            text = {"-V": "cargo 1.101.0-nightly (fixture)", "test": "test result: ok. 1 passed;",
                    "build": "fixture build"}[cmd[1]]
        elif exe == "record_target":
            if case == "timeout":
                raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])
            text = (FIXTURES / (case + ".log")).read_text()
        elif exe == "record_replay":
            text = "".join(json.dumps({"file": p, "result": record_inputs.expected(
                "record", Path(p).read_bytes())}) + "\n" for p in cmd[2:])
        else:
            return real_run(cmd, **kwargs)
        kwargs["stdout"].write(text.encode())
        return subprocess.CompletedProcess(cmd, 0)

    # The two replay rows exercise the gate, not the real Rust implementation.
    argv = ["campaign.py", "--suite", "records", "--label", "local", "--runs", "2000",
            "--seconds", "10", "--toolchain-dir", str(out.parent / "mock"), "--output", str(out)]
    seeds = {"record": [b"", bytes([0, 0, 2, 0, 0, 0])]}
    if case == "startup":
        argv[argv.index("--runs") + 1] = "100"
        seeds = record_inputs.seeds()
    with (patch.object(sys, "argv", argv), patch.object(subprocess, "run", process),
          patch.object(campaign, "source_names", return_value=["protocol_rust/fuzzing/campaign.py"]),
          patch.object(campaign.coverage_evidence, "verify", return_value={"status": "verified"}),
          patch.object(record_inputs, "seeds", return_value=seeds)):
        return campaign.main()


if __name__ == "__main__" and sys.argv[1:2] == ["--fixture"]:
    raise SystemExit(fixture_campaign(sys.argv[2], Path(sys.argv[3])))


def run_case(case, folder):
    folder.mkdir()
    root = folder / "rust-records"
    with (folder / "campaign.log").open("wb") as stream:
        campaign = subprocess.run([sys.executable, "-B", "-S", __file__, "--fixture", case, root],
                                  stdout=stream, stderr=subprocess.STDOUT, timeout=30)
    report = json.loads((root / "result.json").read_bytes())
    [target] = report["targets"]
    if (root / "record/engine.log").read_bytes() != (FIXTURES / (case + ".log")).read_bytes():
        raise ValueError("fixture not consumed")
    result = dict(case=case, commit=report["commit"], engine_exit=target["engine_exit"],
                  budget=target.get("run_budget"), replay=target["differential"]["status"],
                  status=report["status"], campaign_exit=campaign.returncode)
    if Path("ci/record_receipt.py").exists():
        rc, receipt = check_receipt(root, folder / "public", "failure" if campaign.returncode else "success")
        result.update(receipt_exit=rc, outcome=receipt["outcome"], classification=receipt["classification"])
    return result


def check_receipt(root, destination, outcome):
    cmd = [sys.executable, "-B", "-S", "ci/record_receipt.py", outcome, root, destination, "--runs", "2000"]
    completed = subprocess.run(cmd, capture_output=True, timeout=15)
    return completed.returncode, json.loads((destination / "receipt.json").read_bytes())


CASES = ("within", "over", "missing", "conflict")


class RecordVerdict(unittest.TestCase):
    def test_campaign_and_receipt(self):
        for case in CASES:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                folder = Path(tmp) / case
                result = run_case(case, folder)
                receipt = json.loads((folder / "public/receipt.json").read_bytes())
                valid = case == "within"
                self.assertEqual(result["engine_exit"], 0)
                self.assertEqual(result["replay"], "passed" if case in ("within", "over") else "incomplete")
                self.assertEqual(result["status"], "passed" if valid else "failed")
                self.assertEqual(result["campaign_exit"], int(not valid))
                self.assertEqual(result["receipt_exit"], int(not valid))
                self.assertEqual(result["outcome"], "success" if valid else "failure")
                self.assertEqual(receipt["engine_exit"], 0)
                self.assertEqual(receipt["run_budget"], result["budget"])
                self.assertEqual(result["classification"], {
                    "within": "passed", "over": "budget_exceeded"
                }.get(case, "incomplete_or_tool_error"))
                if case == "over":
                    self.assertEqual(result["budget"]["excess"], 140)
                    # An incorrectly supplied success cannot override the observed excess.
                    rc, retry = check_receipt(folder / "rust-records", folder / "retry", "success")
                    self.assertEqual((rc, retry["outcome"]), (1, "failure"))

    def test_record_engine_limits(self):
        for case in ("startup", "timeout"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / "rust-records"
                cmd = [sys.executable, "-B", "-S", __file__, "--fixture", case, root]
                result = subprocess.run(cmd, capture_output=True, timeout=30)
                self.assertEqual(result.returncode, 1)
                report = json.loads((root / "result.json").read_bytes())
                self.assertEqual(report["status"], "failed")
                engines = [c for c in report["commands"] if c["name"] == "record/engine"]
                if case == "startup":
                    self.assertIn("budget too small", report["error"])
                    self.assertEqual(engines, [])
                else:
                    self.assertIn("TimeoutExpired", report["error"])
                    [engine] = engines
                    self.assertEqual(engine["timeout_seconds"], 10)
                    for flag in ("-reload=0", "-runs=2000", "-max_total_time=10"):
                        self.assertIn(flag, engine["argv"])
                    rc, receipt = check_receipt(root, Path(tmp) / "public", "success")
                    self.assertEqual((rc, receipt["outcome"]), (1, "failure"))

    def test_job_failure_and_stale_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "within"
            run_case("within", folder)
            root = folder / "rust-records"
            rc, receipt = check_receipt(root, folder / "failed", "failure")
            self.assertEqual((rc, receipt["outcome"]), (1, "failure"))
            (root / "record/engine.log").write_text("PRIVATE-MARKER")
            rc, receipt = check_receipt(root, folder / "changed", "success")
            self.assertEqual((rc, receipt["outcome"]), (1, "failure"))
            self.assertNotIn("PRIVATE-MARKER", json.dumps(receipt))
            (root / "result.json").unlink()
            rc, receipt = check_receipt(root, folder / "missing", "success")
            self.assertEqual((rc, receipt["outcome"]), (1, "failure"))


if __name__ == "__main__":
    if sys.argv[1:2] == ["--compare"]:
        for case in CASES:
            print(json.dumps(run_case(case, Path(sys.argv[2]) / case)))
    else:
        unittest.main()
