"""Tests for Pan-Tompkins clinical before-vs-after HR impact evaluation."""
from __future__ import annotations

from somyk.clinical import detect_r_peaks, estimate_hr_segments, evaluate_clinical_impact
from somyk.fuzzer import FuzzConfig, fuzz_stream
from somyk.guard import GuardConfig, StreamGuard


def test_clean_mit_bih_r_peak_and_hr(mit_bih_data: tuple) -> None:
    samples, fs_hz, _ = mit_bih_data
    beats, hr_bpm = estimate_hr_segments(samples, fs_hz)
    assert beats == 10
    assert 70.0 <= hr_bpm <= 78.0

    peaks = detect_r_peaks([s.ecg_mV for s in samples], fs_hz)
    assert len(peaks) == 10


def test_guarded_reduces_hr_error_vs_unprotected(mit_bih_data: tuple) -> None:
    samples, fs_hz, _ = mit_bih_data
    for transport, auth_key in (
        ("csv", None),
        ("ble", None),
        ("ble", b"somyk-clinical-key"),
    ):
        res = fuzz_stream(
            samples,
            "all",
            FuzzConfig(seed=42, transport=transport, auth_key=auth_key),
            fs_hz=fs_hz,
        )
        guard = StreamGuard(GuardConfig.for_fs(fs_hz, auth_key=auth_key))
        decisions, _, _ = guard.process_stream(res.wire_items, transport=transport)
        report = evaluate_clinical_impact(
            clean_samples=samples,
            wire_items=res.wire_items,
            decisions=decisions,
            transport=transport,
            fs_hz=fs_hz,
            auth_key=auth_key,
        )

        assert report.baseline_beats == 10
        assert report.unprotected_parse_errors > 0
        # With the Pan-Tompkins detector the unprotected HR error on this dense 8-s stress
        # stream is modest (~6-8 bpm); v0.2's >100 bpm figure came from a fragile detector.
        assert report.guarded_hr_error_bpm < report.unprotected_hr_error_bpm
        assert report.guarded_hr_error_bpm < 12.0
        assert report.hr_error_reduction_bpm > 0.0
        assert report.corrupt_items_blocked > 0
