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


def test_cli_clinical_eval_auth_ble_edf_and_udp_loopback(tmp_path: Path) -> None:
    # 1. CSV + --clinical-eval
    csv_dir = tmp_path / "cli_clinical"
    proc_csv = subprocess.run(
        [
            sys.executable,
            str(CLI_PATH),
            "run",
            "--input",
            str(SAMPLE_CSV),
            "--scenario",
            "all",
            "--clinical-eval",
            "--out-dir",
            str(csv_dir),
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_csv.returncode == 0, proc_csv.stderr
    assert "Clinical HR Impact" in proc_csv.stdout
    rep = json.loads((csv_dir / "audit_report.json").read_text(encoding="utf-8"))
    assert "clinical_impact" in rep
    assert rep["clinical_impact"]["guarded_hr_error_bpm"] < rep["clinical_impact"]["unprotected_hr_error_bpm"]

    # 2. BLE v2 HMAC-SHA256 via stream --loopback
    udp_dir = tmp_path / "cli_udp"
    proc_udp = subprocess.run(
        [
            sys.executable,
            str(CLI_PATH),
            "stream",
            "--loopback",
            "--input",
            str(SAMPLE_CSV),
            "--transport",
            "ble",
            "--auth-key",
            "cli-secret-key",
            "--clinical-eval",
            "--out-dir",
            str(udp_dir),
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_udp.returncode == 0, proc_udp.stderr
    assert "10/10 DETECTED" in proc_udp.stdout

    # 3. EDF sample run
    edf_dir = tmp_path / "cli_edf"
    proc_edf = subprocess.run(
        [
            sys.executable,
            str(CLI_PATH),
            "run",
            "--input",
            str(SAMPLE_CSV.parent / "emg_sample.edf"),
            "--scenario",
            "all",
            "--out-dir",
            str(edf_dir),
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_edf.returncode == 0, proc_edf.stderr
    assert "9/9 DETECTED" in proc_edf.stdout
