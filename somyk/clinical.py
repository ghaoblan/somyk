"""Deterministic Pan-Tompkins R-peak & heart-rate clinical impact evaluator."""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Sequence

from somyk.guard import GuardDecision
from somyk.protocol import Sample, unpack_ble_frame


@dataclass(frozen=True, slots=True)
class ClinicalImpactReport:
    """Before-vs-after downstream heart-rate estimation comparison."""

    baseline_beats: int
    baseline_hr_bpm: float
    unprotected_parse_errors: int
    unprotected_beats: int
    unprotected_hr_bpm: float
    unprotected_hr_error_bpm: float
    guarded_clean_samples: int
    guarded_beats: int
    guarded_hr_bpm: float
    guarded_hr_error_bpm: float
    hr_error_reduction_bpm: float
    corrupt_items_blocked: int

    def to_dict(self) -> dict[str, object]:
        return {
            "baseline_beats": self.baseline_beats,
            "baseline_hr_bpm": round(self.baseline_hr_bpm, 2),
            "unprotected_parse_errors": self.unprotected_parse_errors,
            "unprotected_beats": self.unprotected_beats,
            "unprotected_hr_bpm": round(self.unprotected_hr_bpm, 2),
            "unprotected_hr_error_bpm": round(self.unprotected_hr_error_bpm, 2),
            "guarded_clean_samples": self.guarded_clean_samples,
            "guarded_beats": self.guarded_beats,
            "guarded_hr_bpm": round(self.guarded_hr_bpm, 2),
            "guarded_hr_error_bpm": round(self.guarded_hr_error_bpm, 2),
            "hr_error_reduction_bpm": round(self.hr_error_reduction_bpm, 2),
            "corrupt_items_blocked": self.corrupt_items_blocked,
        }


def detect_r_peaks(values: Sequence[float], fs_hz: float) -> list[int]:
    """Detect QRS R-peak indices via pure-Python Pan-Tompkins-style DSP."""
    n = len(values)
    min_len = max(16, int(round(0.6 * fs_hz)))
    if n < min_len or fs_hz <= 0.0:
        return []

    # 1. Remove slow baseline drift using a causal 200 ms moving average.
    hp_w = max(5, int(round(0.20 * fs_hz)))
    hp = [0.0] * n
    acc = 0.0
    for i, val in enumerate(values):
        acc += val
        if i >= hp_w:
            acc -= values[i - hp_w]
            hp[i] = val - (acc / hp_w)
        else:
            hp[i] = val - (acc / (i + 1))

    # 2. Five-point derivative emphasizing steep QRS slopes + squaring.
    sq = [0.0] * n
    for i in range(2, n - 2):
        deriv = (2.0 * hp[i + 2] + hp[i + 1] - hp[i - 1] - 2.0 * hp[i - 2]) / 8.0
        sq[i] = deriv * deriv

    # 3. 150 ms moving-window integration.
    mw_w = max(3, int(round(0.15 * fs_hz)))
    mwi = [0.0] * n
    mw_acc = 0.0
    for i, val in enumerate(sq):
        mw_acc += val
        if i >= mw_w:
            mw_acc -= sq[i - mw_w]
        mwi[i] = mw_acc / mw_w

    # 4. Adaptive percentile threshold + 250 ms refractory window.
    sorted_mwi = sorted(mwi)
    p50 = sorted_mwi[int(0.50 * (n - 1))]
    p95 = sorted_mwi[int(0.95 * (n - 1))]
    span = max(p95 - p50, 1e-6)
    if span < 5e-5:
        return []
    thresh = p50 + 0.35 * span

    refrac = max(1, int(round(0.25 * fs_hz)))
    peaks: list[int] = []
    i = 1
    while i < n - 1:
        if mwi[i] > thresh and mwi[i] >= mwi[i - 1] and mwi[i] >= mwi[i + 1]:
            if not peaks or (i - peaks[-1]) >= refrac:
                peaks.append(i)
                i += refrac
                continue
        i += 1
    return peaks


def estimate_hr_segments(
    samples: Sequence[Sample],
    fs_hz: float,
    min_rr_s: float = 0.25,
    max_rr_s: float = 1.5,
) -> tuple[int, float]:
    """Estimate beats and heart rate (bpm) across contiguous telemetry segments."""
    if not samples or fs_hz <= 0.0:
        return 0, 0.0

    max_gap_s = 2.5 / fs_hz
    segments: list[list[Sample]] = [[samples[0]]]
    for s in samples[1:]:
        prev = segments[-1][-1]
        dt = s.time_s - prev.time_s
        if 0.0 < dt <= max_gap_s:
            segments[-1].append(s)
        else:
            segments.append([s])

    total_beats = 0
    rr_intervals: list[float] = []
    for seg in segments:
        if len(seg) < max(16, int(round(0.6 * fs_hz))):
            continue
        vals = [s.ecg_mV for s in seg]
        peaks = detect_r_peaks(vals, fs_hz)
        total_beats += len(peaks)
        for i in range(len(peaks) - 1):
            rr_s = seg[peaks[i + 1]].time_s - seg[peaks[i]].time_s
            if min_rr_s <= rr_s <= max_rr_s:
                rr_intervals.append(rr_s)

    if not rr_intervals:
        return total_beats, 0.0
    mean_rr = sum(rr_intervals) / len(rr_intervals)
    return total_beats, 60.0 / mean_rr


def _naive_consume_wire(
    wire_items: Sequence[str] | Sequence[bytes],
    transport: str,
    fs_hz: float,
    auth_key: bytes | None = None,
) -> tuple[list[float], int]:
    """Simulate a naive downstream parser lacking StreamGuard."""
    vals: list[float] = []
    parse_errors = 0

    if transport == "csv":
        for item in wire_items:
            parts = str(item).split(",")
            if len(parts) < 3:
                parse_errors += 1
                continue
            try:
                v = float(parts[2])
            except ValueError:
                parse_errors += 1
                continue
            if math.isfinite(v):
                vals.append(v)
            else:
                parse_errors += 1
    else:
        for item in wire_items:
            raw = bytes(item)  # type: ignore[arg-type]
            try:
                frame = unpack_ble_frame(raw, auth_key=auth_key)
            except Exception:
                parse_errors += 1
                continue
            for v in frame.samples:
                if math.isfinite(v):
                    vals.append(v)
                else:
                    parse_errors += 1

    return vals, parse_errors


def evaluate_clinical_impact(
    clean_samples: Sequence[Sample],
    wire_items: Sequence[str] | Sequence[bytes],
    decisions: Sequence[GuardDecision],
    transport: str,
    fs_hz: float,
    auth_key: bytes | None = None,
) -> ClinicalImpactReport:
    """Compare downstream Pan-Tompkins HR estimation with vs without StreamGuard."""
    base_beats, base_hr = estimate_hr_segments(clean_samples, fs_hz)

    raw_vals, parse_errors = _naive_consume_wire(
        wire_items,
        transport=transport,
        fs_hz=fs_hz,
        auth_key=auth_key,
    )
    unp_peaks = detect_r_peaks(raw_vals, fs_hz)
    unp_rr = [
        (unp_peaks[i + 1] - unp_peaks[i]) / fs_hz
        for i in range(len(unp_peaks) - 1)
        if 0.25 <= (unp_peaks[i + 1] - unp_peaks[i]) / fs_hz <= 1.5
    ]
    unp_hr = (60.0 / (sum(unp_rr) / len(unp_rr))) if unp_rr else 0.0
    unp_err = abs(unp_hr - base_hr)

    # Guarded consumer strictly admits unflagged, accepted samples so noisy/corrupt
    # segments do not distort downstream rhythm estimation.
    clean_guarded: list[Sample] = []
    corrupt_blocked = 0
    for dec in decisions:
        if dec.accepted and not dec.flags:
            clean_guarded.extend(dec.samples)
        else:
            corrupt_blocked += 1

    grd_beats, grd_hr = estimate_hr_segments(clean_guarded, fs_hz)
    grd_err = abs(grd_hr - base_hr)

    return ClinicalImpactReport(
        baseline_beats=base_beats,
        baseline_hr_bpm=base_hr,
        unprotected_parse_errors=parse_errors,
        unprotected_beats=len(unp_peaks),
        unprotected_hr_bpm=unp_hr,
        unprotected_hr_error_bpm=unp_err,
        guarded_clean_samples=len(clean_guarded),
        guarded_beats=grd_beats,
        guarded_hr_bpm=grd_hr,
        guarded_hr_error_bpm=grd_err,
        hr_error_reduction_bpm=max(0.0, unp_err - grd_err),
        corrupt_items_blocked=corrupt_blocked,
    )
