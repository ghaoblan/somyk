"""Tests for tamper-evident audit reporting and SHA-256 verification."""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from somyk.audit import build_audit_report, verify_audit_report, write_audit_artifacts
from somyk.fuzzer import FuzzConfig, fuzz_stream
from somyk.guard import GuardConfig, StreamGuard


def _generate_report(mit_bih_data: tuple, transport: str = "csv") -> dict:
    samples, fs_hz, input_sha256 = mit_bih_data
    res = fuzz_stream(samples, "all", FuzzConfig(seed=42, transport=transport), fs_hz=fs_hz)
    guard = StreamGuard(GuardConfig(fs_hz=fs_hz))
    decisions, sanitized, metrics = guard.process_stream(res.wire_items, transport=transport)
    return build_audit_report(
        input_path="samples/ecg_sample.csv",
        input_sha256=input_sha256,
        mutated_stream_sha256=res.mutated_sha256,
        transport=transport,
        seed=42,
        fs_hz=fs_hz,
        scenarios=res.scenarios,
        sample_count=len(samples),
        events=res.events,
        decisions=decisions,
        sanitized_samples=sanitized,
        metrics=metrics,
    )


@pytest.mark.parametrize("transport", ["csv", "ble"])
def test_audit_report_detects_all_scenarios_and_verifies_intact(
    mit_bih_data: tuple,
    tmp_path: Path,
    transport: str,
) -> None:
    report = _generate_report(mit_bih_data, transport=transport)
    ok, errors = verify_audit_report(report)
    assert ok is True
    assert errors == []

    statuses = {row["scenario"]: row["status"] for row in report["scenario_verification"]}
    assert len(statuses) == 9
    assert all(status == "DETECTED" for status in statuses.values())

    json_path, md_path = write_audit_artifacts(report, tmp_path)
    assert json_path.is_file()
    assert md_path.is_file()
    assert verify_audit_report(json_path) == (True, [])

    md_text = md_path.read_text(encoding="utf-8")
    assert report["digests"]["input_sha256"] in md_text
    assert report["digests"]["mutated_stream_sha256"] in md_text
    assert report["report_seal_sha256"] in md_text
    assert "FDA 524B" in md_text
    assert "ISO 14971" in md_text


def test_audit_verification_catches_tampering(mit_bih_data: tuple, tmp_path: Path) -> None:
    report = _generate_report(mit_bih_data, transport="csv")

    # 1. Tamper input digest
    t1 = copy.deepcopy(report)
    t1["digests"]["input_sha256"] = "f" * 64
    ok1, errs1 = verify_audit_report(t1)
    assert ok1 is False and errs1

    # 2. Tamper metric
    t2 = copy.deepcopy(report)
    t2["metrics"]["rejected_items"] = 0
    ok2, errs2 = verify_audit_report(t2)
    assert ok2 is False and errs2

    # 3. Tamper audit_chain entry content
    t3 = copy.deepcopy(report)
    t3["audit_chain"][0]["detail"] = "tampered"
    ok3, errs3 = verify_audit_report(t3)
    assert ok3 is False and len(errs3) >= 2  # both seal and entry hash break

    # 4. Delete an entry from audit_chain
    t4 = copy.deepcopy(report)
    del t4["audit_chain"][1]
    ok4, errs4 = verify_audit_report(t4)
    assert ok4 is False and len(errs4) >= 2

    # 5. Tamper guard_flags_sha256
    t5 = copy.deepcopy(report)
    t5["digests"]["guard_flags_sha256"] = "0" * 64
    ok5, errs5 = verify_audit_report(t5)
    assert ok5 is False and errs5

    # 6. Corrupted JSON file on disk
    bad_file = tmp_path / "broken.json"
    bad_file.write_text("{not-json", encoding="utf-8")
    ok6, errs6 = verify_audit_report(bad_file)
    assert ok6 is False and errs6

    # Re-verifying JSON file after editing on disk
    json_path, _ = write_audit_artifacts(report, tmp_path)
    disk_data = json.loads(json_path.read_text(encoding="utf-8"))
    disk_data["metrics"]["accepted_items"] += 1
    json_path.write_text(json.dumps(disk_data), encoding="utf-8")
    ok7, errs7 = verify_audit_report(json_path)
    assert ok7 is False and errs7
