"""Deterministic Pan-Tompkins R-peak & heart-rate clinical impact evaluator."""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Sequence

from somyk.guard import GuardDecision
from somyk.protocol import Sample, unpack_ble_frame
from somyk.qrs import BeatMatch, detect_qrs, match_beats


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
    """Detect QRS R-peak indices with the pure-stdlib Pan-Tompkins detector.

    Thin wrapper around :func:`somyk.qrs.detect_qrs` (5-15 Hz band-pass, derivative,
    squaring, 150 ms MWI, adaptive thresholds with search-back). Validated in
    ``benchmarks/BENCHMARK_REPORT.md`` against all 48 MIT-BIH records.
    """
    return detect_qrs(values, fs_hz)


def _legacy_detect_r_peaks(values: Sequence[float], fs_hz: float) -> list[int]:
    """Original v0.2 percentile-threshold detector (kept for reference only)."""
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


# ---------------------------------------------------------------------------
# R-peak Sensitivity / PPV against reference annotations (clean vs fuzzed vs guarded)
# ---------------------------------------------------------------------------

GUARD_POLICIES: tuple[str, ...] = ("guarded", "guarded_strict")


@dataclass(frozen=True, slots=True)
class RPeakStateResult:
    """Beat detection quality and data retention for one pipeline state."""

    state: str
    match: BeatMatch
    samples_available: int
    sample_retention: float
    beats_covered: int
    beat_retention: float
    hr_bpm: float
    hr_error_bpm: float

    @property
    def beat_errors(self) -> int:
        return self.match.fn + self.match.fp

    def to_dict(self) -> dict[str, object]:
        return {
            "state": self.state,
            **self.match.to_dict(),
            "beat_errors": self.beat_errors,
            "samples_available": self.samples_available,
            "sample_retention": round(self.sample_retention, 4),
            "beats_covered": self.beats_covered,
            "beat_retention": round(self.beat_retention, 4),
            "hr_bpm": round(self.hr_bpm, 2),
            "hr_error_bpm": round(self.hr_error_bpm, 2),
        }


@dataclass(frozen=True, slots=True)
class RPeakImpactReport:
    """Clean / fuzzed-unguarded / fuzzed+guarded R-peak Se & PPV comparison.

    ``guarded`` keeps every sample StreamGuard *accepted* (flagged-but-accepted samples
    such as powerline hum or baseline drift pass through); ``guarded_strict`` also
    quarantines flagged samples. Retention fields expose how much signal each policy
    gives up to obtain its error reduction.
    """

    ref_beats: int
    ref_hr_bpm: float
    tolerance_s: float
    eval_start_s: float
    eval_end_s: float
    states: dict[str, RPeakStateResult]

    def error_reduction(self, policy: str = "guarded") -> dict[str, float]:
        unp = self.states["fuzzed_unguarded"]
        grd = self.states[policy]
        return {
            "beat_errors": float(unp.beat_errors - grd.beat_errors),
            "hr_error_bpm": round(unp.hr_error_bpm - grd.hr_error_bpm, 3),
        }

    def to_dict(self) -> dict[str, object]:
        return {
            "ref_beats": self.ref_beats,
            "ref_hr_bpm": round(self.ref_hr_bpm, 2),
            "tolerance_s": self.tolerance_s,
            "eval_window_s": [round(self.eval_start_s, 4), round(self.eval_end_s, 4)],
            "states": {k: v.to_dict() for k, v in self.states.items()},
            "error_reduction": {p: self.error_reduction(p) for p in GUARD_POLICIES if p in self.states},
        }


def _naive_consume_wire_timed(
    wire_items: Sequence[str] | Sequence[bytes],
    transport: str,
    fs_hz: float,
    auth_key: bytes | None = None,
) -> tuple[list[float], list[float]]:
    """Naive consumer: keep every finite value and the timestamp the wire claims for it."""
    vals: list[float] = []
    times: list[float] = []
    if transport == "csv":
        for item in wire_items:
            parts = str(item).split(",")
            if len(parts) < 3:
                continue
            try:
                v = float(parts[2])
            except ValueError:
                continue
            if not math.isfinite(v):
                continue
            try:
                t = float(parts[1])
            except ValueError:
                t = float("nan")
            vals.append(v)
            times.append(t)
    else:
        for item in wire_items:
            try:
                frame = unpack_ble_frame(bytes(item), auth_key=auth_key)  # type: ignore[arg-type]
            except Exception:
                continue
            for k, v in enumerate(frame.samples):
                if math.isfinite(v):
                    vals.append(v)
                    times.append(frame.time_s + k / fs_hz)
    return vals, times


def _segments(samples: Sequence[Sample], fs_hz: float) -> list[list[Sample]]:
    if not samples:
        return []
    max_gap_s = 2.5 / fs_hz
    segs: list[list[Sample]] = [[samples[0]]]
    for s in samples[1:]:
        dt = s.time_s - segs[-1][-1].time_s
        if 0.0 < dt <= max_gap_s:
            segs[-1].append(s)
        else:
            segs.append([s])
    return segs


def _detect_on_segments(samples: Sequence[Sample], fs_hz: float, min_segment_s: float) -> list[list[float]]:
    """Run the detector on each contiguous segment; return detection times per segment."""
    out: list[list[float]] = []
    for seg in _segments(samples, fs_hz):
        if len(seg) < int(min_segment_s * fs_hz):
            continue
        peaks = detect_qrs([s.ecg_mV for s in seg], fs_hz)
        out.append([seg[p].time_s for p in peaks])
    return out


def _hr_from_runs(runs: Sequence[Sequence[float]], min_rr_s: float = 0.25, max_rr_s: float = 2.0) -> float:
    rr = [
        b - a
        for run in runs
        for a, b in zip(run, run[1:])
        if math.isfinite(a) and math.isfinite(b) and min_rr_s <= (b - a) <= max_rr_s
    ]
    return 60.0 * len(rr) / sum(rr) if rr else 0.0


def evaluate_rpeak_impact(
    clean_samples: Sequence[Sample],
    wire_items: Sequence[str] | Sequence[bytes],
    decisions: Sequence[GuardDecision],
    transport: str,
    fs_hz: float,
    ref_beat_times_s: Sequence[float],
    *,
    auth_key: bytes | None = None,
    tol_s: float = 0.150,
    margin_s: float = 0.5,
    min_segment_s: float = 1.0,
) -> RPeakImpactReport:
    """R-peak Se/PPV (+/-``tol_s``) vs reference beats for clean, fuzzed and guarded data.

    Only reference beats and detections inside ``[t0 + margin_s, t_end - margin_s)``
    are scored, identically for every state.
    """
    if not clean_samples:
        raise ValueError("clean_samples must not be empty")
    t0 = clean_samples[0].time_s
    n_clean = len(clean_samples)
    lo, hi = t0 + margin_s, clean_samples[-1].time_s - margin_s

    def _in(t: float) -> bool:
        return math.isfinite(t) and lo <= t < hi

    def _idx(t: float) -> int:
        return int(round((t - t0) * fs_hz))

    lo_i, hi_i = max(0, _idx(lo)), min(n_clean, _idx(hi))
    window_n = max(1, hi_i - lo_i)
    ref = [t for t in ref_beat_times_s if _in(t)]
    ref_hr = _hr_from_runs([ref])

    def _state(name: str, runs: list[list[float]], avail_times: Sequence[float]) -> RPeakStateResult:
        det = [t for run in runs for t in run if _in(t) or not math.isfinite(t)]
        avail = {i for i in (_idx(t) for t in avail_times if math.isfinite(t)) if lo_i <= i < hi_i}
        covered = sum(1 for t in ref if _idx(t) in avail)
        hr = _hr_from_runs([[t for t in run if _in(t)] for run in runs])
        return RPeakStateResult(
            state=name,
            match=match_beats(ref, det, tol_s),
            samples_available=len(avail),
            sample_retention=len(avail) / window_n,
            beats_covered=covered,
            beat_retention=covered / len(ref) if ref else 1.0,
            hr_bpm=hr,
            hr_error_bpm=abs(hr - ref_hr) if hr > 0.0 else ref_hr,
        )

    states: dict[str, RPeakStateResult] = {}
    clean_peaks = detect_qrs([s.ecg_mV for s in clean_samples], fs_hz)
    states["clean"] = _state(
        "clean", [[clean_samples[p].time_s for p in clean_peaks]], [s.time_s for s in clean_samples]
    )

    vals, times = _naive_consume_wire_timed(wire_items, transport, fs_hz, auth_key)
    unp_peaks = detect_qrs(vals, fs_hz)
    states["fuzzed_unguarded"] = _state("fuzzed_unguarded", [[times[p] for p in unp_peaks]], times)

    accepted: list[Sample] = []
    strict: list[Sample] = []
    for dec in decisions:
        if dec.accepted:
            accepted.extend(dec.samples)
            if not dec.flags:
                strict.extend(dec.samples)
    for name, kept in (("guarded", accepted), ("guarded_strict", strict)):
        states[name] = _state(name, _detect_on_segments(kept, fs_hz, min_segment_s), [s.time_s for s in kept])

    return RPeakImpactReport(
        ref_beats=len(ref),
        ref_hr_bpm=ref_hr,
        tolerance_s=tol_s,
        eval_start_s=lo,
        eval_end_s=hi,
        states=states,
    )
