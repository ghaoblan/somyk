"""End-to-end subprocess tests for cli.py."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_PATH = REPO_ROOT / "cli.py"
SAMPLE_CSV = REPO_ROOT / "samples" / "ecg_sample.csv"


@pytest.mark.parametrize("transport", ["csv", "ble"])
def test_cli_run_and_verify_roundtrip(tmp_path: Path, transport: str) -> None:
    out_dir = tmp_path / f"out_{transport}"
    run_proc = subprocess.run(
        [
            sys.executable,
            str(CLI_PATH),
            "run",
            "--input",
            str(SAMPLE_CSV),
            "--scenario",
            "all",
            "--transport",
            transport,
            "--out-dir",
            str(out_dir),
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert run_proc.returncode == 0, run_proc.stderr
    assert "9/9 DETECTED" in run_proc.stdout
    assert "Latency (us)" in run_proc.stdout

    json_report = out_dir / "audit_report.json"
    md_report = out_dir / "audit_report.md"
    assert json_report.is_file()
    assert md_report.is_file()

    verify_proc = subprocess.run(
        [sys.executable, str(CLI_PATH), "verify", "--report", str(json_report)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert verify_proc.returncode == 0, verify_proc.stdout
    assert "PASS:" in verify_proc.stdout

    # Tamper the JSON artifact and verify CLI returns exit code 1.
    payload = json.loads(json_report.read_text(encoding="utf-8"))
    payload["metrics"]["rejected_items"] = 999999
    json_report.write_text(json.dumps(payload), encoding="utf-8")

    tamper_proc = subprocess.run(
        [sys.executable, str(CLI_PATH), "verify", "--report", str(json_report)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert tamper_proc.returncode == 1
    assert "FAIL:" in tamper_proc.stdout
