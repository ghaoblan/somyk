"""Deterministic pure-stdlib Pan-Tompkins QRS detector and beat-matching utilities.

Pipeline (Pan & Tompkins, IEEE TBME 32(3):230-236, 1985), sample-rate generic:

1. 5-15 Hz band-pass (2nd-order Butterworth high-pass + low-pass biquads, causal),
2. five-point derivative,
3. squaring,
4. 150 ms moving-window integration (MWI),
5. adaptive dual thresholds (signal/noise peak estimates) with a 200 ms refractory
   period, T-wave discrimination (< 360 ms and < 50 % of the previous QRS slope) and
   RR-based search-back at half threshold,
6. R-peak localisation as the max-|band-passed| sample in the window preceding the
   MWI peak.

Beat matching follows the ANSI/AAMI EC57 convention of a fixed match window
(default +/-150 ms) with one-to-one greedy pairing.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Sequence

# MIT-BIH beat annotation codes counted as QRS complexes (ANSI/AAMI EC57).
BEAT_SYMBOLS: frozenset[str] = frozenset(
    {"N", "L", "R", "B", "A", "a", "J", "S", "V", "r", "F", "e", "j", "n", "E", "/", "f", "Q", "?"}
)


def _biquad_coeffs(kind: str, fc: float, fs: float, q: float = 1.0 / math.sqrt(2.0)) -> tuple[float, ...]:
    """RBJ-cookbook 2nd-order Butterworth low/high-pass coefficients (b0, b1, b2, a1, a2)."""
    w0 = 2.0 * math.pi * fc / fs
    alpha = math.sin(w0) / (2.0 * q)
    c = math.cos(w0)
    a0 = 1.0 + alpha
    if kind == "low":
        b0, b1, b2 = (1.0 - c) / 2.0, 1.0 - c, (1.0 - c) / 2.0
    elif kind == "high":
        b0, b1, b2 = (1.0 + c) / 2.0, -(1.0 + c), (1.0 + c) / 2.0
    else:  # pragma: no cover - internal misuse
        raise ValueError(kind)
    return b0 / a0, b1 / a0, b2 / a0, (-2.0 * c) / a0, (1.0 - alpha) / a0


def _biquad(x: Sequence[float], coeffs: tuple[float, ...]) -> list[float]:
    b0, b1, b2, a1, a2 = coeffs
    y = [0.0] * len(x)
    x1 = x2 = y1 = y2 = 0.0
    if x:
        # Start in steady state for a constant input to avoid a large onset transient.
        x1 = x2 = x[0]
        dc_gain = (b0 + b1 + b2) / (1.0 + a1 + a2)
        y1 = y2 = x[0] * dc_gain
    for i, xi in enumerate(x):
        yi = b0 * xi + b1 * x1 + b2 * x2 - a1 * y1 - a2 * y2
        x2, x1 = x1, xi
        y2, y1 = y1, yi
        y[i] = yi
    return y


def bandpass_qrs(values: Sequence[float], fs_hz: float, lo_hz: float = 5.0, hi_hz: float = 15.0) -> list[float]:
    """Causal 5-15 Hz band-pass used by Pan-Tompkins."""
    hp = _biquad(values, _biquad_coeffs("high", lo_hz, fs_hz))
    return _biquad(hp, _biquad_coeffs("low", min(hi_hz, 0.45 * fs_hz), fs_hz))


@dataclass(frozen=True, slots=True)
class QRSDetectorConfig:
    """Tunable Pan-Tompkins parameters (defaults follow the original paper)."""

    mwi_s: float = 0.150
    refractory_s: float = 0.200
    t_wave_window_s: float = 0.360
    searchback_rr_factor: float = 1.66
    learning_s: float = 2.0
    locate_window_s: float = 0.250


def detect_qrs(
    values: Sequence[float],
    fs_hz: float,
    config: QRSDetectorConfig | None = None,
) -> list[int]:
    """Return R-peak sample indices detected in ``values`` (mV) sampled at ``fs_hz``."""
    cfg = config or QRSDetectorConfig()
    n = len(values)
    if fs_hz <= 0.0 or n < int(0.5 * fs_hz):
        return []

    bp = bandpass_qrs(values, fs_hz)

    # Five-point derivative (causal form), squaring, moving-window integration.
    der = [0.0] * n
    k = fs_hz / 8.0
    for i in range(4, n):
        der[i] = (2.0 * bp[i] + bp[i - 1] - bp[i - 3] - 2.0 * bp[i - 4]) * k
    w = max(1, int(round(cfg.mwi_s * fs_hz)))
    mwi = [0.0] * n
    acc = 0.0
    for i in range(n):
        acc += der[i] * der[i]
        if i >= w:
            acc -= der[i - w] * der[i - w]
        mwi[i] = acc / w

    refractory = max(1, int(round(cfg.refractory_s * fs_hz)))

    # Candidate fiducial marks: MWI local maxima separated by >= refractory (keep larger).
    cands: list[int] = []
    for i in range(1, n - 1):
        if mwi[i] > mwi[i - 1] and mwi[i] >= mwi[i + 1] and mwi[i] > 0.0:
            if cands and i - cands[-1] < refractory:
                if mwi[i] > mwi[cands[-1]]:
                    cands[-1] = i
            else:
                cands.append(i)
    if not cands:
        return []

    learn = mwi[: max(1, min(n, int(cfg.learning_s * fs_hz)))]
    spki = 0.25 * max(learn)
    npki = 0.5 * (sum(learn) / len(learn))
    slope_w = w

    def _slope(idx: int) -> float:
        lo = max(0, idx - slope_w)
        return max((abs(v) for v in der[lo : idx + 1]), default=0.0)

    qrs: list[int] = []
    qrs_slopes: list[float] = []
    rr: list[int] = []
    pending: list[int] = []  # noise-classified candidates since the last QRS (for search-back)

    def _accept(idx: int, searchback: bool) -> None:
        nonlocal spki
        peak = mwi[idx]
        spki = (0.25 * peak + 0.75 * spki) if searchback else (0.125 * peak + 0.875 * spki)
        if qrs:
            rr.append(idx - qrs[-1])
            if len(rr) > 8:
                rr.pop(0)
        qrs.append(idx)
        qrs_slopes.append(_slope(idx))
        pending.clear()

    for idx in cands:
        thr1 = npki + 0.25 * (spki - npki)
        thr2 = 0.5 * thr1

        # RR search-back: a long gap means a beat was probably missed.
        if qrs and rr and pending:
            rr_avg = sum(rr) / len(rr)
            if idx - qrs[-1] > cfg.searchback_rr_factor * rr_avg:
                eligible = [p for p in pending if p - qrs[-1] >= refractory and mwi[p] > thr2]
                if eligible:
                    _accept(max(eligible, key=lambda p: mwi[p]), searchback=True)

        peak = mwi[idx]
        if peak > thr1:
            if qrs and idx - qrs[-1] < int(cfg.t_wave_window_s * fs_hz):
                if _slope(idx) < 0.5 * qrs_slopes[-1]:
                    npki = 0.125 * peak + 0.875 * npki  # T wave
                    pending.append(idx)
                    continue
            _accept(idx, searchback=False)
        else:
            npki = 0.125 * peak + 0.875 * npki
            pending.append(idx)

    # Locate the R peak in the band-passed signal preceding each MWI fiducial mark.
    loc = max(1, int(round(cfg.locate_window_s * fs_hz)))
    peaks: list[int] = []
    for idx in qrs:
        lo = max(0, idx - loc)
        best = max(range(lo, idx + 1), key=lambda j: abs(bp[j]))
        if not peaks or best - peaks[-1] >= refractory:
            peaks.append(best)
    return peaks


@dataclass(frozen=True, slots=True)
class BeatMatch:
    """One-to-one beat matching outcome."""

    tp: int
    fn: int
    fp: int

    @property
    def sensitivity(self) -> float | None:
        return self.tp / (self.tp + self.fn) if (self.tp + self.fn) else None

    @property
    def ppv(self) -> float | None:
        return self.tp / (self.tp + self.fp) if (self.tp + self.fp) else None

    def to_dict(self) -> dict[str, object]:
        se, ppv = self.sensitivity, self.ppv
        return {
            "tp": self.tp,
            "fn": self.fn,
            "fp": self.fp,
            "sensitivity": None if se is None else round(se, 4),
            "ppv": None if ppv is None else round(ppv, 4),
        }


def match_beats(ref_times_s: Sequence[float], det_times_s: Sequence[float], tol_s: float = 0.150) -> BeatMatch:
    """Greedy one-to-one matching of detections to reference beats within +/-tol_s."""
    ref = sorted(t for t in ref_times_s if math.isfinite(t))
    det = sorted(t for t in det_times_s if math.isfinite(t))
    n_nonfinite = sum(1 for t in det_times_s if not math.isfinite(t))
    i = j = tp = 0
    while i < len(ref) and j < len(det):
        d = det[j] - ref[i]
        if abs(d) <= tol_s:
            # Prefer the closer of two candidate detections for this reference beat.
            if j + 1 < len(det) and abs(det[j + 1] - ref[i]) < abs(d):
                j += 1
                continue
            tp += 1
            i += 1
            j += 1
        elif d < 0:
            j += 1
        else:
            i += 1
    return BeatMatch(tp=tp, fn=len(ref) - tp, fp=len(det) - tp + n_nonfinite)
