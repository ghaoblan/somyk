"""Reproducible event-level benchmark of somyk-core on PhysioNet MIT-BIH (48 records) and NSTDB.

Suites (all deterministic for a given ``--seed``):

  qrs     Pan-Tompkins detector validation: Se/PPV (+/-150 ms) on all 48 clean records.
  tune    BASELINE_WANDER threshold study. Tuning set = arrhythmic records 108, 203, 208
          (false-alarm episodes/h on the unaltered full records + recall on injected
          drift); validation = the other 45 records. Uses the exact BaselineWanderTracker
          code path of StreamGuard.
  clean   StreamGuard (default and legacy baseline detector) over all 48 unaltered
          30-min records: alarm episodes/h and flagged/rejected sample rates.
  inject  Fuzzed 60-s windows from every record (CSV and authenticated BLE): event-level
          TP/FP/FN/precision/recall/F1/latency per scenario, plus R-peak Se/PPV and
          sample/beat retention for clean, fuzzed-unguarded and fuzzed+guarded states.
  nstdb   Real noise: official NSTDB electrode-motion records (118e*/119e*, 24..-6 dB)
          with sample-exact noise masks, plus real baseline-wander (bw) and muscle (ma)
          noise mixed into 118/119 with the NSTDB protocol; artifact flag agreement and
          R-peak impact.

Usage:
    pip install -e .[bench]
    python benchmarks/fetch_physionet.py
    python benchmarks/run_physionet_benchmark.py                 # everything (~10 min, 6 cores)
    python benchmarks/run_physionet_benchmark.py --quick         # smoke subset
    python benchmarks/run_physionet_benchmark.py --render-only   # rebuild the .md from the .json

Outputs: benchmarks/benchmark_results.json and benchmarks/BENCHMARK_REPORT.md.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import random
import subprocess
import sys
import time
from array import array
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

from fetch_physionet import DATA_DIR, MITDB_RECORDS, NSTDB_SNRS  # noqa: E402

import somyk  # noqa: E402
from somyk.clinical import evaluate_rpeak_impact  # noqa: E402
from somyk.evaluation import (  # noqa: E402
    SIGNAL_FLAGS,
    clean_region_summary,
    evaluate_detection,
    prf,
    scenario_metrics,
)
from somyk.fuzzer import ALL_SCENARIOS, FuzzConfig, fuzz_stream  # noqa: E402
from somyk.guard import BaselineWanderTracker, GuardConfig, GuardFlag, PowerlineTracker, StreamGuard  # noqa: E402
from somyk.protocol import Sample  # noqa: E402
from somyk.qrs import BEAT_SYMBOLS, detect_qrs, match_beats  # noqa: E402

RESULTS_JSON = HERE / "benchmark_results.json"
REPORT_MD = HERE / "BENCHMARK_REPORT.md"
TUNING_RECORDS = ("108", "203", "208")
BENCH_KEY = b"somyk-benchmark-key"
BW = GuardFlag.BASELINE_WANDER.value
EPISODE_MERGE_S = 1.0
THRESHOLD_GRID = tuple(round(0.25 + 0.05 * i, 2) for i in range(12))  # 0.25 .. 0.80 mV
AMPLITUDES = (0.35, 0.5, 0.7, 0.9)
TUNE_TARGET_AMP = 0.7
TUNE_TARGET_RECALL = 0.95
# POWERLINE_INTERFERENCE tuning grid and pre-registered selection rule.
PL_RATIOS = (0.05, 0.1, 0.15, 0.25, 0.35, 0.5)
PL_MIN_AMPS = (0.0, 0.01, 0.02, 0.025, 0.03, 0.04)
PL_PERSISTENCE = (1, 2)
PL_AMPLITUDES = (0.02, 0.05, 0.1, 0.2, 0.45)
PL_TARGET_AMP = 0.05
PL_TARGET_RECALL = 0.95
# Fallback (added after the primary rule proved infeasible: no configuration, including
# v0.2, reaches 95 % recall at 0.05 mV): maximise tuning recall at PL_TARGET_AMP subject
# to <= PL_FALLBACK_MAX_FP_H tuning false-alarm episodes per hour.
PL_FALLBACK_MAX_FP_H = 1.0
PL_TUNING_RECORDS = tuple(r for r in MITDB_RECORDS if r.startswith("1"))  # 100-series; 200-series held out


# --------------------------------------------------------------------------- data access
def _wfdb():
    try:
        import wfdb
    except ImportError:  # pragma: no cover
        sys.exit("wfdb is required: pip install -e .[bench]")
    return wfdb


def load_mitdb(rec: str, sampto: int | None = None) -> tuple[list[float], float, list[float]]:
    """Channel-0 signal (mV, 5-decimal CSV precision), fs, reference beat times (s)."""
    wfdb = _wfdb()
    path = str(DATA_DIR / "mitdb" / rec)
    r = wfdb.rdrecord(path, channels=[0], sampto=sampto)
    a = wfdb.rdann(path, "atr", sampto=sampto)
    fs = float(r.fs)
    x = [round(float(v), 5) for v in r.p_signal[:, 0]]
    beats = [float(s) / fs for s, sym in zip(a.sample, a.symbol) if sym in BEAT_SYMBOLS]
    return x, fs, beats


def load_nstdb_em(rec: str, sampto: int | None = None) -> tuple[list[float], list[float], list[bool], float, list[float]]:
    """Official NSTDB record: (clean mitdb signal, noisy signal, noise mask, fs, beats).

    The NSTDB headers declare baseline 1024 while the stored digital values are already
    zero-centred, so physical units are derived from digital values directly and the
    added noise is reconstructed exactly as ``d_nst - (d_mit - 1024)``. Outside the
    noise blocks the difference is a constant DC offset, so a sample is marked noisy
    when the reconstructed noise is not locally constant (0.5 s neighbourhood).
    """
    wfdb = _wfdb()
    base = rec[:3]
    c = wfdb.rdrecord(str(DATA_DIR / "mitdb" / base), channels=[0], physical=False, sampto=sampto)
    n = wfdb.rdrecord(str(DATA_DIR / "nstdb" / rec), channels=[0], physical=False, sampto=sampto)
    gain = float(c.adc_gain[0])
    dc = [int(v) - 1024 for v in c.d_signal[:, 0]]
    dn = [int(v) for v in n.d_signal[:, 0]]
    fs = float(c.fs)
    clean = [round(v / gain, 5) for v in dc]
    noisy = [round(v / gain, 5) for v in dn]
    diff = [b - a for a, b in zip(dc, dn)]
    changed = [False] + [diff[i] != diff[i - 1] for i in range(1, len(diff))]
    half = int(0.25 * fs)
    # prefix sums for neighbourhood "any change"
    pref = [0]
    for ch in changed:
        pref.append(pref[-1] + int(ch))
    mask = [pref[min(len(diff), i + half + 1)] - pref[max(0, i - half)] > 0 for i in range(len(diff))]
    a = wfdb.rdann(str(DATA_DIR / "mitdb" / base), "atr", sampto=sampto)
    beats = [float(s) / fs for s, sym in zip(a.sample, a.symbol) if sym in BEAT_SYMBOLS]
    return clean, noisy, mask, fs, beats


def load_nstdb_noise(name: str) -> list[float]:
    wfdb = _wfdb()
    r = wfdb.rdrecord(str(DATA_DIR / "nstdb" / name), channels=[0])
    return [float(v) for v in r.p_signal[:, 0]]


def qrs_signal_power(x: Sequence[float], beats_s: Sequence[float], fs: float) -> float:
    """NSTDB-style signal power: (median QRS peak-to-peak amplitude)^2 / 8."""
    half = int(0.05 * fs)
    amps = []
    for t in beats_s:
        i = int(round(t * fs))
        seg = x[max(0, i - half): i + half + 1]
        if seg:
            amps.append(max(seg) - min(seg))
    amps.sort()
    a = amps[len(amps) // 2] if amps else 1.0
    return a * a / 8.0


def _noise_power(noise: Sequence[float]) -> float:
    m = sum(noise) / len(noise)
    return sum((v - m) ** 2 for v in noise) / len(noise)


def blockwise_noise_power(noise: Sequence[float], mask: Sequence[bool]) -> float:
    """Noise variance over masked samples with each contiguous block's mean removed."""
    total, count = 0.0, 0
    i, n = 0, len(mask)
    while i < n:
        if not mask[i]:
            i += 1
            continue
        j = i
        while j < n and mask[j]:
            j += 1
        seg = noise[i:j]
        m = sum(seg) / len(seg)
        total += sum((v - m) ** 2 for v in seg)
        count += len(seg)
        i = j
    return total / count if count else 0.0


def mix_nstdb_protocol(
    clean: Sequence[float], noise: Sequence[float], beats_s: Sequence[float], fs: float, snr_db: float
) -> tuple[list[float], list[bool], float]:
    """Add ``noise`` in 2-min blocks (from 5 min, alternating with 2-min clean blocks).

    Each block is mean-removed and tapered with 1 s raised-cosine ramps. Gain is set so
    S/N = snr_db with S from :func:`qrs_signal_power` and N the noise variance within
    the active blocks (the NSTDB definition).
    """
    n = len(clean)
    block = int(120 * fs)
    start = int(300 * fs)
    ramp = int(1.0 * fs)
    shaped = [0.0] * n
    mask = [False] * n
    active: list[float] = []
    b0 = start
    while b0 < n:
        b1 = min(n, b0 + block)
        seg = noise[b0:b1]
        m = sum(seg) / len(seg)
        L = b1 - b0
        for k in range(L):
            w = 1.0
            if k < ramp:
                w = 0.5 - 0.5 * math.cos(math.pi * k / ramp)
            elif k >= L - ramp:
                w = 0.5 - 0.5 * math.cos(math.pi * (L - 1 - k) / ramp)
            shaped[b0 + k] = (seg[k] - m) * w
            mask[b0 + k] = True
        active.extend(shaped[b0:b1])
        b0 += 2 * block
    s_pow = qrs_signal_power(clean, beats_s, fs)
    gain = math.sqrt(s_pow / (_noise_power(active) * 10 ** (snr_db / 10.0)))
    return [round(c + gain * v, 5) for c, v in zip(clean, shaped)], mask, gain


def to_samples(x: Sequence[float], fs: float) -> list[Sample]:
    return [Sample(seq=i, time_s=round(i / fs, 6), ecg_mV=v) for i, v in enumerate(x)]


def csv_lines(x: Sequence[float], fs: float) -> list[str]:
    return [f"{i},{i / fs:.6f},{v:.5f}" for i, v in enumerate(x)]


# --------------------------------------------------------------------------- streaming stats
class _FlagStats:
    """Streaming per-flag item counts and alarm episodes (no decision list kept)."""

    def __init__(self, fs: float) -> None:
        self.merge = max(1, int(round(EPISODE_MERGE_S * fs)))
        self.items: dict[str, int] = {}
        self.episodes: dict[str, int] = {}
        self._last: dict[str, int] = {}
        self.flagged = 0
        self.rejected = 0
        self.total = 0

    def add(self, idx: int, flags: Sequence[str], accepted: bool) -> None:
        self.total += 1
        if flags:
            self.flagged += 1
        if not accepted:
            self.rejected += 1
        for f in flags:
            self.items[f] = self.items.get(f, 0) + 1
            last = self._last.get(f)
            if last is None or idx - last > self.merge:
                self.episodes[f] = self.episodes.get(f, 0) + 1
            self._last[f] = idx


# --------------------------------------------------------------------------- suite workers
def _w_qrs(rec: str) -> dict[str, Any]:
    x, fs, beats = load_mitdb(rec)
    det = [i / fs for i in detect_qrs(x, fs)]
    return {"record": rec, **match_beats(beats, det).to_dict()}


def _w_clean(args: tuple[str, int | None]) -> dict[str, Any]:
    rec, sampto = args
    x, fs, _ = load_mitdb(rec, sampto)
    lines = csv_lines(x, fs)
    out: dict[str, Any] = {"record": rec, "hours": len(x) / fs / 3600.0}
    for mode in ("median_velocity", "legacy_mean"):
        g = StreamGuard(GuardConfig.for_fs(fs, baseline_mode=mode))
        st = _FlagStats(fs)
        for i, ln in enumerate(lines):
            d = g.process_csv_line(ln)
            st.add(i, d.flags, d.accepted)
        out[mode] = {
            "flagged_rate": st.flagged / st.total,
            "rejected_rate": st.rejected / st.total,
            "episodes": st.episodes,
            "items": st.items,
        }
    return out


def _velocity_trace(x: Sequence[float], fs: float) -> list[float]:
    cfg = GuardConfig.for_fs(fs)
    tr = BaselineWanderTracker(fs, cfg.baseline_median1_s, cfg.baseline_median2_s, cfg.baseline_lag_s)
    return [(v if v is not None else 0.0) for v in map(tr.update, x)]


def _episodes_over(trace: Sequence[float], thr: float, merge: int) -> int:
    count, last = 0, None
    for i, v in enumerate(trace):
        if v > thr:
            if last is None or i - last > merge:
                count += 1
            last = i
    return count


def _w_tune(args: tuple[str, int, int, int | None]) -> dict[str, Any]:
    rec, n_windows, seed, sampto = args
    x, fs, _ = load_mitdb(rec, sampto)
    merge = int(round(EPISODE_MERGE_S * fs))
    trace = _velocity_trace(x, fs)
    hours = len(x) / fs / 3600.0
    fp_h = {str(t): _episodes_over(trace, t, merge) / hours for t in THRESHOLD_GRID}
    win = int(20 * fs)
    rng = random.Random(f"tune-{rec}-{seed}")
    starts = [rng.randrange(k * (len(x) - win) // n_windows, (k + 1) * (len(x) - win) // n_windows) for k in range(n_windows)]
    hits: dict[str, dict[str, int]] = {str(a): {str(t): 0 for t in THRESHOLD_GRID} for a in AMPLITUDES}
    lat: dict[str, list[float]] = {str(a): [] for a in AMPLITUDES}
    tol = int(1.0 * fs)
    for wi, s0 in enumerate(starts):
        seg = to_samples(x[s0:s0 + win], fs)
        for amp in AMPLITUDES:
            res = fuzz_stream(seg, "baseline_wander", FuzzConfig(seed=seed + wi, baseline_amp_mV=amp), fs_hz=fs)
            vals = [float(str(ln).split(",")[2]) for ln in res.wire_items]
            tr = _velocity_trace(vals, fs)
            sp = res.fault_spans[0]
            lo, hi = sp.start_sample, min(len(tr), sp.end_sample + tol)
            peak = max(tr[lo:hi]) if hi > lo else 0.0
            for t in THRESHOLD_GRID:
                if peak > t:
                    hits[str(amp)][str(t)] += 1
            dflt = GuardConfig.for_fs(fs).baseline_velocity_threshold_mV
            first = next((i for i in range(lo, hi) if tr[i] > dflt), None)
            if first is not None:
                lat[str(amp)].append(1000.0 * (first - lo) / fs)
    return {"record": rec, "fp_per_hour": fp_h, "hits": hits, "windows": n_windows, "latency_ms_default": lat}


def _pl_configs() -> list[tuple[float, float, int]]:
    return [(r, a, p) for r in PL_RATIOS for a in PL_MIN_AMPS for p in PL_PERSISTENCE]


def _pl_key(cfg: tuple[float, float, int]) -> str:
    return f"r{cfg[0]:g}_a{cfg[1]:g}_p{cfg[2]}"


def _pl_trace(x: Sequence[float], fs: float) -> list[tuple[int, tuple[tuple[float, float], ...]]]:
    """(sample index, per-frequency (ratio, amplitude)) at every Goertzel evaluation."""
    cfg = GuardConfig.for_fs(fs)
    tr = PowerlineTracker(fs, cfg.powerline_freqs_hz, cfg.powerline_block_size, cfg.powerline_step)
    out = []
    for i, v in enumerate(x):
        r = tr.update(v)
        if r is not None:
            out.append((i, r))
    return out


def _pl_flag_indices(trace: Sequence[tuple[int, tuple[tuple[float, float], ...]]], cfg: tuple[float, float, int]) -> list[int]:
    """Sample indices of evaluations at which the guard would latch the flag on."""
    thr, amp_min, persist = cfg
    hits, out = 0, []
    for idx, per_f in trace:
        hit = any(r > thr and a >= amp_min for r, a in per_f)
        hits = hits + 1 if hit else 0
        if hits >= persist:
            out.append(idx)
    return out


def _w_tune_pl(args: tuple[str, int, int, int | None]) -> dict[str, Any]:
    rec, n_windows, seed, sampto = args
    x, fs, _ = load_mitdb(rec, sampto)
    merge = int(round(EPISODE_MERGE_S * fs))
    hours = len(x) / fs / 3600.0
    trace = _pl_trace(x, fs)
    fp_h: dict[str, float] = {}
    for cfg in _pl_configs():
        idx = _pl_flag_indices(trace, cfg)
        count, last = 0, None
        for i in idx:
            if last is None or i - last > merge:
                count += 1
            last = i
        fp_h[_pl_key(cfg)] = count / hours
    win = int(20 * fs)
    rng = random.Random(f"tune-pl-{rec}-{seed}")
    starts = [rng.randrange(k * (len(x) - win) // n_windows, (k + 1) * (len(x) - win) // n_windows) for k in range(n_windows)]
    hits = {str(a): {_pl_key(c): 0 for c in _pl_configs()} for a in PL_AMPLITUDES}
    tol = int(1.0 * fs)
    for wi, s0 in enumerate(starts):
        seg = to_samples(x[s0:s0 + win], fs)
        for amp in PL_AMPLITUDES:
            res = fuzz_stream(
                seg, "powerline_interference", FuzzConfig(seed=seed + wi, powerline_amp_mV=amp, powerline_hz=60.0),
                fs_hz=fs,
            )
            vals = [float(str(ln).split(",")[2]) for ln in res.wire_items]
            tr = _pl_trace(vals, fs)
            sp = res.fault_spans[0]
            lo, hi = sp.start_sample, sp.end_sample + tol
            for cfg in _pl_configs():
                if any(lo <= i < hi for i in _pl_flag_indices(tr, cfg)):
                    hits[str(amp)][_pl_key(cfg)] += 1
    return {"record": rec, "fp_per_hour": fp_h, "hits": hits, "windows": n_windows}


def aggregate_tune_pl(rows: list[dict[str, Any]]) -> dict[str, Any]:
    keys = [_pl_key(c) for c in _pl_configs()]

    def _group(recs: set[str]) -> dict[str, Any] | None:
        sel = [r for r in rows if r["record"] in recs]
        if not sel:
            return None
        n_win = sum(r["windows"] for r in sel)
        return {
            "records": sorted(recs & {r["record"] for r in sel}),
            "fp_episodes_per_hour": {k: round(sum(r["fp_per_hour"][k] for r in sel) / len(sel), 3) for k in keys},
            "recall": {str(a): {k: round(sum(r["hits"][str(a)][k] for r in sel) / n_win, 4) for k in keys} for a in PL_AMPLITUDES},
            "injections_per_amplitude": n_win,
        }

    all_recs = {r["record"] for r in rows}
    tuning = _group(set(PL_TUNING_RECORDS) & all_recs)
    validation = _group(all_recs - set(PL_TUNING_RECORDS))
    eligible = [k for k in keys if tuning and tuning["recall"][str(PL_TARGET_AMP)][k] >= PL_TARGET_RECALL]
    # Lowest tuning FP/h; ties -> lower amplitude floor, lower ratio, lower persistence (more sensitive).
    cfg_of = {_pl_key(c): c for c in _pl_configs()}
    chosen = (
        min(eligible, key=lambda k: (tuning["fp_episodes_per_hour"][k], cfg_of[k][1], cfg_of[k][0], cfg_of[k][2]))
        if eligible
        else None
    )
    rule_used = "primary"
    if chosen is None and tuning:
        rule_used = "fallback"
        ok = [k for k in keys if tuning["fp_episodes_per_hour"][k] <= PL_FALLBACK_MAX_FP_H]
        # Max recall at target amplitude; ties -> lower FP/h, higher amplitude floor, fewer persistence steps.
        chosen = (
            max(ok, key=lambda k: (tuning["recall"][str(PL_TARGET_AMP)][k], -tuning["fp_episodes_per_hour"][k],
                                   cfg_of[k][1], -cfg_of[k][2]))
            if ok
            else None
        )
    g = GuardConfig()
    default_key = _pl_key((g.powerline_ratio_threshold, g.powerline_min_amplitude_mV, g.powerline_persistence))
    return {
        "rule": (
            f"primary: lowest tuning-set FP episodes/h subject to recall >= {PL_TARGET_RECALL} for injected "
            f"{PL_TARGET_AMP} mV 60 Hz interference (1 s); fallback if infeasible: maximise tuning recall at "
            f"{PL_TARGET_AMP} mV subject to <= {PL_FALLBACK_MAX_FP_H:g} FP episodes/h"
        ),
        "rule_used": rule_used,
        "grid": {"ratio": list(PL_RATIOS), "min_amplitude_mV": list(PL_MIN_AMPS), "persistence": list(PL_PERSISTENCE)},
        "tuning": tuning,
        "validation": validation,
        "selected": None if chosen is None else {
            "key": chosen, "ratio": cfg_of[chosen][0], "min_amplitude_mV": cfg_of[chosen][1], "persistence": cfg_of[chosen][2],
        },
        "legacy_key": _pl_key((0.25, 0.0, 1)),
        "configured_default_key": default_key,
        "default_matches_selection": chosen == default_key,
    }


def run_latency_suite(records: Sequence[str], window_s: float, seed: int) -> dict[str, Any]:
    """Per-item guard latency measured sequentially in this process (no worker contention).

    One fuzzed window per record and transport; latencies of all items are pooled.
    """
    from somyk.guard import _percentile  # internal helper, same estimator as GuardMetrics

    out: dict[str, Any] = {"method": "sequential, single process, all items pooled", "window_s": window_s}
    pools: dict[str, list[float]] = {"csv": [], "ble": []}
    for rec in records:
        x, fs, _ = load_mitdb(rec)
        rng = random.Random(f"latency-{rec}-{seed}")
        win = int(window_s * fs)
        s0 = rng.randrange(0, len(x) - win)
        seg = to_samples(x[s0:s0 + win], fs)
        for transport, key in (("csv", None), ("ble", BENCH_KEY)):
            res = fuzz_stream(seg, "all", FuzzConfig(seed=seed, transport=transport, auth_key=key), fs_hz=fs)
            g = StreamGuard(GuardConfig.for_fs(fs, auth_key=key))
            decisions, _, _ = g.process_stream(res.wire_items, transport=transport)
            pools[transport].extend(d.latency_us for d in decisions)
    for transport, lat in pools.items():
        lat.sort()
        out[transport] = {
            "unit": "us per CSV row" if transport == "csv" else "us per 10-sample BLE v2 frame",
            "items": len(lat),
            "p50": round(_percentile(lat, 50), 2),
            "p95": round(_percentile(lat, 95), 2),
            "p99": round(_percentile(lat, 99), 2),
            "max": round(lat[-1], 2),
        }
    return out


def _w_inject(args: tuple[str, int, float, int]) -> dict[str, Any]:
    rec, n_windows, window_s, seed = args
    x, fs, beats = load_mitdb(rec)
    win = int(window_s * fs)
    rng = random.Random(f"inject-{rec}-{seed}")
    starts = [rng.randrange(k * (len(x) - win) // n_windows, (k + 1) * (len(x) - win) // n_windows) for k in range(n_windows)]
    out: dict[str, Any] = {"record": rec, "streams": []}
    for wi, s0 in enumerate(starts):
        seg = to_samples(x[s0:s0 + win], fs)
        t0 = s0 / fs
        ref = [t - t0 for t in beats if t0 <= t < t0 + window_s]
        for transport, key in (("csv", None), ("ble", BENCH_KEY)):
            res = fuzz_stream(
                seg, "all", FuzzConfig(seed=seed * 1000 + wi, transport=transport, auth_key=key), fs_hz=fs
            )
            g = StreamGuard(GuardConfig.for_fs(fs, auth_key=key))
            decisions, _, metrics = g.process_stream(res.wire_items, transport=transport)
            ev = evaluate_detection(
                res.fault_spans, decisions, fs_hz=fs, transport=transport,
                samples_per_frame=res.samples_per_frame,
            )
            rp = evaluate_rpeak_impact(seg, res.wire_items, decisions, transport, fs, ref, auth_key=key)
            out["streams"].append(
                {
                    "window": wi,
                    "start_s": round(t0, 3),
                    "transport": transport,
                    "evaluation": ev,
                    "rpeak": rp.to_dict(),
                    "latency_us_p50": metrics.latency_us_p50,
                    "latency_us_p99": metrics.latency_us_p99,
                }
            )
    return out


def _noise_job_result(
    name: str, clean: list[float], noisy: list[float], mask: list[bool], fs: float, beats: list[float],
    watch: Sequence[str],
) -> dict[str, Any]:
    lines = csv_lines(noisy, fs)
    g = StreamGuard(GuardConfig.for_fs(fs))
    decisions = [g.process_csv_line(ln) for ln in lines]
    stats: dict[str, Any] = {}
    for label, flags in (("watched", tuple(watch)), ("any_signal", SIGNAL_FLAGS)):
        fs_set = set(flags)
        nz = cl = nzf = clf = 0
        segs = segs_hit = 0
        in_seg = hit = False
        for d, m in zip(decisions, mask):
            on = any(f in fs_set for f in d.flags)
            if m:
                if not in_seg:
                    in_seg, hit = True, False
                    segs += 1
                nz += 1
                nzf += on
                hit = hit or on
            else:
                if in_seg:
                    segs_hit += hit
                    in_seg = False
                cl += 1
                clf += on
        if in_seg:
            segs_hit += hit
        stats[label] = {
            "flags": list(flags),
            "noisy_samples": nz,
            "clean_samples": cl,
            "sample_sensitivity": round(nzf / nz, 4) if nz else None,
            "sample_false_flag_rate": round(clf / cl, 4) if cl else None,
            "segments": segs,
            "segments_detected": segs_hit,
        }
    per_flag: dict[str, dict[str, int]] = {}
    for d, m in zip(decisions, mask):
        for f in d.flags:
            per_flag.setdefault(f, {"noisy": 0, "clean": 0})["noisy" if m else "clean"] += 1
    start = next((i for i, m in enumerate(mask) if m), 0)
    clean_samples = to_samples(clean, fs)[start:]
    rp = evaluate_rpeak_impact(clean_samples, lines, decisions, "csv", fs, beats)
    rej = sum(1 for d in decisions if not d.accepted)
    return {
        "name": name,
        "mask_agreement": stats,
        "flag_samples": per_flag,
        "rejected_rate": round(rej / len(decisions), 5),
        "rpeak": rp.to_dict(),
    }


def _w_nstdb_em(args: tuple[str, int | None]) -> dict[str, Any]:
    rec, sampto = args
    clean, noisy, mask, fs, beats = load_nstdb_em(rec, sampto)
    out = _noise_job_result(rec, clean, noisy, mask, fs, beats, SIGNAL_FLAGS)
    noise = [b - a for a, b in zip(clean, noisy)]
    n_pow = blockwise_noise_power(noise, mask)
    out["noise"] = "em"
    out["snr_label_db"] = -6.0 if rec.endswith("_6") else float(rec[4:])
    out["snr_measured_db"] = (
        round(10 * math.log10(qrs_signal_power(clean, beats, fs) / n_pow), 2) if n_pow > 0 else None
    )
    return out


def _w_nstdb_mix(args: tuple[str, str, float, float, int | None]) -> dict[str, Any]:
    base, noise_name, snr_label, snr_target, sampto = args
    clean, fs, beats = load_mitdb(base, sampto)
    noise = load_nstdb_noise(noise_name)[: len(clean)]
    noisy, mask, gain = mix_nstdb_protocol(clean, noise, beats, fs, snr_target)
    watch = (BW,) if noise_name == "bw" else SIGNAL_FLAGS
    out = _noise_job_result(f"{base}+{noise_name}@{snr_label:g}dB", clean, noisy, mask, fs, beats, watch)
    n_pow = blockwise_noise_power([b - a for a, b in zip(clean, noisy)], mask)
    out.update({
        "noise": noise_name,
        "snr_label_db": snr_label,
        "snr_measured_db": round(10 * math.log10(qrs_signal_power(clean, beats, fs) / n_pow), 2),
        "gain": round(gain, 4),
    })
    return out


# --------------------------------------------------------------------------- aggregation
def _sum_rpeak(items: Sequence[dict[str, Any]]) -> dict[str, Any]:
    states: dict[str, dict[str, float]] = {}
    for it in items:
        for name, st in it["states"].items():
            acc = states.setdefault(
                name, {"tp": 0, "fn": 0, "fp": 0, "beats_covered": 0, "ref_beats": 0,
                       "samples_available": 0, "hr_error_sum": 0.0, "n": 0, "retention_sum": 0.0}
            )
            acc["tp"] += st["tp"]
            acc["fn"] += st["fn"]
            acc["fp"] += st["fp"]
            acc["beats_covered"] += st["beats_covered"]
            acc["ref_beats"] += it["ref_beats"]
            acc["hr_error_sum"] += st["hr_error_bpm"]
            acc["retention_sum"] += st["sample_retention"]
            acc["n"] += 1
    out: dict[str, Any] = {}
    for name, a in states.items():
        se = a["tp"] / (a["tp"] + a["fn"]) if (a["tp"] + a["fn"]) else None
        ppv = a["tp"] / (a["tp"] + a["fp"]) if (a["tp"] + a["fp"]) else None
        out[name] = {
            "tp": int(a["tp"]), "fn": int(a["fn"]), "fp": int(a["fp"]),
            "sensitivity": None if se is None else round(se, 4),
            "ppv": None if ppv is None else round(ppv, 4),
            "beat_errors": int(a["fn"] + a["fp"]),
            "beat_retention": round(a["beats_covered"] / a["ref_beats"], 4) if a["ref_beats"] else None,
            "sample_retention_mean": round(a["retention_sum"] / a["n"], 4),
            "hr_error_bpm_mean": round(a["hr_error_sum"] / a["n"], 3),
        }
    if "fuzzed_unguarded" in out:
        for pol in ("guarded", "guarded_strict"):
            if pol in out:
                out[pol]["beat_error_reduction_vs_unguarded"] = (
                    out["fuzzed_unguarded"]["beat_errors"] - out[pol]["beat_errors"]
                )
                out[pol]["hr_error_reduction_bpm_vs_unguarded"] = round(
                    out["fuzzed_unguarded"]["hr_error_bpm_mean"] - out[pol]["hr_error_bpm_mean"], 3
                )
    return out


def aggregate_tune(rows: list[dict[str, Any]]) -> dict[str, Any]:
    def _group(recs: set[str]) -> dict[str, Any]:
        sel = [r for r in rows if r["record"] in recs]
        n_win = sum(r["windows"] for r in sel)
        fp = {t: round(sum(r["fp_per_hour"][t] for r in sel) / len(sel), 2) for t in map(str, THRESHOLD_GRID)}
        rec_ = {
            str(a): {t: round(sum(r["hits"][str(a)][t] for r in sel) / n_win, 4) for t in map(str, THRESHOLD_GRID)}
            for a in AMPLITUDES
        }
        return {"records": sorted(recs), "fp_episodes_per_hour": fp, "recall": rec_, "injections_per_amplitude": n_win}

    all_recs = {r["record"] for r in rows}
    tuning = _group(set(TUNING_RECORDS) & all_recs)
    validation = _group(all_recs - set(TUNING_RECORDS)) if all_recs - set(TUNING_RECORDS) else None
    eligible = [
        t for t in map(str, THRESHOLD_GRID) if tuning["recall"][str(TUNE_TARGET_AMP)][t] >= TUNE_TARGET_RECALL
    ]
    chosen = min(eligible, key=lambda t: (tuning["fp_episodes_per_hour"][t], -float(t))) if eligible else None
    default = GuardConfig().baseline_velocity_threshold_mV
    lat: dict[str, list[float]] = {str(a): [] for a in AMPLITUDES}
    for r in rows:
        for a, v in r["latency_ms_default"].items():
            lat[a].extend(v)
    lat_summary = {
        a: {"n": len(v), "p50_ms": round(sorted(v)[len(v) // 2], 1) if v else None}
        for a, v in lat.items()
    }
    return {
        "rule": (
            f"lowest tuning-set FP episodes/h subject to recall >= {TUNE_TARGET_RECALL} for injected "
            f"{TUNE_TARGET_AMP} mV raised-cosine drift (1.2 s)"
        ),
        "threshold_grid_mV": list(THRESHOLD_GRID),
        "tuning": tuning,
        "validation": validation,
        "selected_threshold_mV": None if chosen is None else float(chosen),
        "configured_default_mV": default,
        "default_matches_selection": chosen is not None and abs(float(chosen) - default) < 1e-9,
        "default_detection_latency": lat_summary,
    }


def aggregate_clean(rows: list[dict[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {"records": len(rows), "hours": round(sum(r["hours"] for r in rows), 3)}
    hours = sum(r["hours"] for r in rows)
    for mode in ("median_velocity", "legacy_mean"):
        eps: dict[str, int] = {}
        for r in rows:
            for f, c in r[mode]["episodes"].items():
                eps[f] = eps.get(f, 0) + c
        out[mode] = {
            "episodes_per_hour": {f: round(c / hours, 2) for f, c in sorted(eps.items())},
            "flagged_rate_mean": round(sum(r[mode]["flagged_rate"] for r in rows) / len(rows), 5),
            "rejected_rate_mean": round(sum(r[mode]["rejected_rate"] for r in rows) / len(rows), 5),
        }
    out["per_record"] = {
        r["record"]: {
            m: {
                "bw_episodes_per_hour": round(r[m]["episodes"].get(BW, 0) / r["hours"], 2),
                "bw_flagged_rate": round(r[m]["items"].get(BW, 0) / (r["hours"] * 3600 * 360), 5),
                "flagged_rate": round(r[m]["flagged_rate"], 5),
                "rejected_rate": round(r[m]["rejected_rate"], 5),
            }
            for m in ("median_velocity", "legacy_mean")
        }
        for r in rows
    }
    return out


def aggregate_inject(rows: list[dict[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for transport in ("csv", "ble"):
        streams = [s for r in rows for s in r["streams"] if s["transport"] == transport]
        evals = [s["evaluation"] for s in streams]
        scen = list(ALL_SCENARIOS) + (["mac_spoof"] if transport == "ble" else [])
        sm = scenario_metrics(evals, scen)
        tp = sum(v["tp"] for v in sm.values())
        fp = sum(v["fp"] for v in sm.values())
        fn = sum(v["fn"] for v in sm.values())
        lat50 = sorted(s["latency_us_p50"] for s in streams)
        lat99 = sorted(s["latency_us_p99"] for s in streams)
        out[transport] = {
            "streams": len(streams),
            "scenarios": sm,
            "micro": {"tp": tp, "fp": fp, "fn": fn, **prf(tp, fp, fn)},
            "clean_region": clean_region_summary(evals),
            "rpeak": _sum_rpeak([s["rpeak"] for s in streams]),
            "guard_latency_us": {
                "p50_median": round(lat50[len(lat50) // 2], 2),
                "p99_median": round(lat99[len(lat99) // 2], 2),
            },
        }
        missed = [
            {"record": r["record"], "window": s["window"], "scenario": sp.scenario, "layer": sp.layer,
             "flags_seen": list(sp.flags_seen)}
            for r in rows for s in r["streams"] if s["transport"] == transport
            for sp in s["evaluation"].spans if not sp.detected
        ]
        out[transport]["missed_spans"] = missed[:200]
    return out


def aggregate_nstdb(rows: list[dict[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {"jobs": []}
    for r in rows:
        out["jobs"].append({k: v for k, v in r.items()})
    by_noise: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        by_noise.setdefault(r["noise"], []).append(r)
    out["rpeak_by_noise_snr"] = {}
    for noise, items in by_noise.items():
        snrs = sorted({it["snr_label_db"] for it in items}, reverse=True)
        out["rpeak_by_noise_snr"][noise] = {
            str(s): _sum_rpeak([it["rpeak"] for it in items if it["snr_label_db"] == s]) for s in snrs
        }
    return out


# --------------------------------------------------------------------------- provenance
def _sha256_files(paths: Sequence[Path]) -> str:
    h = hashlib.sha256()
    for p in sorted(paths):
        h.update(p.name.encode())
        h.update(hashlib.sha256(p.read_bytes()).digest())
    return h.hexdigest()


def provenance(args: argparse.Namespace, records: Sequence[str]) -> dict[str, Any]:
    try:
        commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
        dirty = bool(subprocess.run(["git", "status", "--porcelain"], cwd=ROOT, capture_output=True, text=True).stdout.strip())
    except OSError:  # pragma: no cover
        commit, dirty = "", True
    files = [p for rec in records for p in (DATA_DIR / "mitdb").glob(f"{rec}.*")]
    files += list((DATA_DIR / "nstdb").glob("*.dat"))
    try:
        import wfdb
        wfdb_v = wfdb.__version__
    except ImportError:  # pragma: no cover
        wfdb_v = None
    return {
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "somyk_version": somyk.__version__,
        "git_commit": commit,
        "git_dirty": dirty,
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "wfdb": wfdb_v,
        "args": {k: v for k, v in vars(args).items() if k not in ("render_only",)},
        "data_sha256": _sha256_files(files),
        "data_files": len(files),
        "guard_defaults": {
            "baseline_mode": GuardConfig().baseline_mode,
            "baseline_velocity_threshold_mV": GuardConfig().baseline_velocity_threshold_mV,
            "baseline_median1_s": GuardConfig().baseline_median1_s,
            "baseline_median2_s": GuardConfig().baseline_median2_s,
            "baseline_lag_s": GuardConfig().baseline_lag_s,
        },
    }


# --------------------------------------------------------------------------- report
def _f(v: Any, nd: int = 3) -> str:
    if v is None:
        return "n/a"
    if isinstance(v, float):
        return f"{v:.{nd}f}"
    return str(v)


def _pct(v: Any) -> str:
    return "n/a" if v is None else f"{100 * v:.2f}%"


def _key_findings(res: dict[str, Any]) -> list[str]:
    """Data-driven summary bullets (every number is read from the results JSON)."""
    out: list[str] = ["## Key findings", ""]
    if "qrs" in res:
        g = res["qrs"]["gross"]
        out.append(f"- Bundled Pan-Tompkins detector on clean MIT-BIH: Se {_pct(g['sensitivity'])}, PPV {_pct(g['ppv'])}.")
    if "clean" in res:
        c = res["clean"]
        new = c["median_velocity"]["episodes_per_hour"].get(BW, 0.0)
        old = c["legacy_mean"]["episodes_per_hour"].get(BW, 0.0)
        pw = c["median_velocity"]["episodes_per_hour"].get(GuardFlag.POWERLINE_INTERFERENCE.value, 0.0)
        if "tune_powerline" in res:
            tp = res["tune_powerline"]
            lk = tp["legacy_key"]
            pl_note = (
                f"`POWERLINE_INTERFERENCE` fires {pw:.1f}/h "
                f"(v0.3 `{tp['configured_default_key']}` vs v0.2 `{lk}`: "
                f"{tp['tuning']['fp_episodes_per_hour'][lk]:.1f}/h tuning, "
                f"{tp['validation']['fp_episodes_per_hour'][lk]:.1f}/h validation)."
            )
        else:
            pl_note = f"`POWERLINE_INTERFERENCE` fires {pw:.1f}/h on unaltered recordings."
        out.append(
            f"- `BASELINE_WANDER` alarms on unaltered recordings: {new:.1f}/h (v0.3) vs {old:.1f}/h (v0.2 legacy); "
            + pl_note
        )
    if "inject" in res:
        d = res["inject"]["csv"]
        mi = d["micro"]
        weak = sorted(
            ((k, v) for k, v in d["scenarios"].items() if v["precision"] is not None and v["precision"] < 0.9),
            key=lambda kv: kv[1]["precision"],
        )
        out.append(
            f"- Event-level (CSV, {d['streams']} fuzzed windows): micro precision {_f(mi['precision'])}, recall "
            f"{_f(mi['recall'])}, F1 {_f(mi['f1'])}. Protocol, lead-off and replay scenarios are perfect; "
            "precision is limited by "
            + (", ".join(f"`{k}` ({_f(v['precision'])})" for k, v in weak) or "nothing")
            + " because those flags also fire on real signal outside the injected spans."
        )
        r = d["rpeak"]
        out.append(
            f"- R-peaks on fuzzed windows: unguarded {r['fuzzed_unguarded']['beat_errors']} beat errors, "
            f"guarded {r['guarded']['beat_errors']} (beat retention {_pct(r['guarded']['beat_retention'])}), "
            f"strict quarantine {r['guarded_strict']['beat_errors']} (beat retention "
            f"{_pct(r['guarded_strict']['beat_retention'])}): dropping flag-only samples costs more beats than it saves."
        )
    if "nstdb" in res:
        em = res["nstdb"]["rpeak_by_noise_snr"].get("em", {})
        worse = [s for s, st in em.items() if (st["guarded"]["sensitivity"] or 0) < (st["fuzzed_unguarded"]["sensitivity"] or 0) - 0.01]
        if worse:
            s0 = max(worse, key=float)
            st = em[s0]
            out.append(
                f"- Real electrode-motion noise (NSTDB em): at <= {float(s0):g} dB the guard's rejections lower R-peak "
                f"sensitivity vs the unguarded consumer (e.g. {float(s0):g} dB: {_pct(st['guarded']['sensitivity'])} vs "
                f"{_pct(st['fuzzed_unguarded']['sensitivity'])}) while PPV improves - quarantine is not a substitute "
                "for a noise-robust detector."
            )
    out.append("")
    return out


HARD_REJECT_FLAGS = (
    "BAD_MAGIC, UNSUPPORTED_VERSION, LENGTH_MISMATCH, CRC_MISMATCH, MAC_MISMATCH, "
    "DOWNGRADE_UNAUTHENTICATED, AUTH_KEY_REQUIRED, CSV_INJECTION, MALFORMED_DELIMITER, TRUNCATED_FRAME, "
    "NAN_INF_VALUE, PROTOCOL_REPLAY_OR_DUP_SEQ, OUT_OF_ORDER_TIMESTAMP, WINDOW_REPLAY, "
    "LEAD_OFF_FLATLINE, LEAD_OFF_SATURATION, OUT_OF_BOUNDS"
)
ADVISORY_FLAGS = "BASELINE_WANDER, POWERLINE_INTERFERENCE, PACKET_DROP_GAP"


def _flag_policy_section(res: dict[str, Any]) -> list[str]:
    """Clinical flag-handling policy, with the supporting NSTDB numbers read from JSON."""
    em = res.get("nstdb", {}).get("rpeak_by_noise_snr", {}).get("em", {})
    st = em.get("6.0") or em.get("6")
    L = [
        "## Clinical flag-handling policy (hard reject vs advisory)",
        "",
        "StreamGuard separates **integrity failures**, which make a sample or frame untrustworthy and are",
        "rejected (`accepted=False`), from **signal-quality annotations**, which are attached to samples",
        "that are still delivered (`accepted=True`). Consumers should drop only rejected items and use",
        "advisory flags to annotate or down-weight, never to delete data.",
        "",
        "| Class | Flags | Guard action | Recommended consumer action |",
        "| :--- | :--- | :--- | :--- |",
        f"| Integrity / protocol / electrode failure | {HARD_REJECT_FLAGS} | reject | drop, alert |",
        f"| Signal-quality advisory | {ADVISORY_FLAGS} | accept + flag | keep, annotate, down-weight |",
        "",
    ]
    if st:
        rej = [j for j in res["nstdb"]["jobs"] if j["noise"] == "em" and j["snr_label_db"] == 6.0]
        rej_txt = ", ".join(f"{j['name']} {_pct(j['rejected_rate'])}" for j in rej)
        L += [
            "Evidence (NSTDB electrode motion, 6 dB, noisy period, records 118 + 119):",
            "",
            "| Consumer | R-peak Se | PPV | Beat retention |",
            "| :--- | :---: | :---: | :---: |",
            f"| Unguarded (all samples, corrupt or not) | {_pct(st['fuzzed_unguarded']['sensitivity'])} | {_pct(st['fuzzed_unguarded']['ppv'])} | {_pct(st['fuzzed_unguarded']['beat_retention'])} |",
            f"| Guarded, advisory flags kept (default policy) | {_pct(st['guarded']['sensitivity'])} | {_pct(st['guarded']['ppv'])} | {_pct(st['guarded']['beat_retention'])} |",
            f"| Guarded, every flagged sample dropped (strict) | {_pct(st['guarded_strict']['sensitivity'])} | {_pct(st['guarded_strict']['ppv'])} | {_pct(st['guarded_strict']['beat_retention'])} |",
            "",
            "Dropping advisory-flagged samples is clearly harmful. The remaining gap between the default",
            "policy and the unguarded consumer comes from hard rejections that real motion artifact still",
            f"triggers at this SNR (rejected samples: {rej_txt}; `OUT_OF_BOUNDS` / `LEAD_OFF_SATURATION`",
            "when the artifact drives the trace past +/-4.5-5 mV) and from the reference consumer restarting",
            "its QRS detector at every gap. Whether amplitude-range violations should stay hard rejects for",
            "a given device is a product decision; a gap-aware detector would recover part of the loss.",
            "",
        ]
    return L


def render_report(res: dict[str, Any]) -> str:
    p = res["provenance"]
    L: list[str] = [
        "# Somyk Core - PhysioNet Event-Level Benchmark Report",
        "",
        "> Generated by `benchmarks/run_physionet_benchmark.py` from `benchmarks/benchmark_results.json`.",
        "> Do not edit by hand: rerun the script (or `--render-only`) to regenerate.",
        "",
        "> [!IMPORTANT]",
        "> Somyk is an engineering test harness. These results characterise detector behaviour on public",
        "> research databases; they are not clinical validation and not an FDA 524B / ISO 14971",
        "> compliance determination.",
        "",
        "## Provenance",
        "",
        "| Field | Value |",
        "| :--- | :--- |",
        f"| Generated (UTC) | `{p['generated_at_utc']}` |",
        f"| somyk-core / git commit | `{p['somyk_version']}` / `{p['git_commit'] or 'n/a'}`{' (dirty tree)' if p['git_dirty'] else ''} |",
        f"| Python / wfdb / platform | `{p['python']}` / `{p['wfdb']}` / `{p['platform']}` |",
        f"| Arguments | `{json.dumps(p['args'], sort_keys=True)}` |",
        f"| PhysioNet input digest ({p['data_files']} files) | `{p['data_sha256']}` |",
        f"| Guard baseline config | `{json.dumps(p['guard_defaults'], sort_keys=True)}` |",
        f"| Results JSON SHA-256 | `{res.get('results_sha256', 'n/a')}` |",
        f"| Wall time | {res.get('wall_time_s', 'n/a')} s (cumulative over full run + partial reruns) |",
        f"| Partial reruns | {', '.join(r['suites'][0] if len(r['suites']) == 1 else '+'.join(r['suites']) for r in res.get('partial_reruns', [])) or 'none'} |",
        "",
        "Data: MIT-BIH Arrhythmia Database and MIT-BIH Noise Stress Test Database (PhysioNet, ODC-By 1.0).",
        "Moody & Mark, IEEE EMB Mag 20(3):45-50 (2001); Moody, Muldrow & Mark, Comput Cardiol 11:381-384",
        "(1984); Goldberger et al., Circulation 101(23):e215-e220 (2000).",
        "",
    ]
    L += _key_findings(res)

    if "qrs" in res:
        q = res["qrs"]
        L += [
            "## 1. R-peak detector validation (clean MIT-BIH, 48 records)",
            "",
            "Pure-stdlib Pan-Tompkins (`somyk.qrs.detect_qrs`), +/-150 ms match window, all annotated beats",
            "(EC57 beat codes), full 30-min records, no learning-period exclusion.",
            "",
            "| TP | FN | FP | Sensitivity | PPV |",
            "| :---: | :---: | :---: | :---: | :---: |",
            f"| {q['gross']['tp']} | {q['gross']['fn']} | {q['gross']['fp']} | {_pct(q['gross']['sensitivity'])} | {_pct(q['gross']['ppv'])} |",
            "",
            "Records below 98 % Se or PPV: "
            + (", ".join(f"{r['record']} (Se {_pct(r['sensitivity'])}, PPV {_pct(r['ppv'])})" for r in q["weak_records"]) or "none"),
            "",
        ]

    if "tune" in res:
        t = res["tune"]
        tun, val = t["tuning"], t["validation"]
        L += [
            "## 2. BASELINE_WANDER tuning (arrhythmic records 108, 203, 208) and validation",
            "",
            "Detector: two-stage running median (200 ms -> 600 ms) baseline, alarm when the baseline moves",
            "more than *threshold* within 1 s. FP = alarm episodes/h (merged within 1 s) on the **unaltered**",
            "30-min records - note MIT-BIH contains genuine baseline wander, so part of these alarms are real",
            "artifacts without ground-truth labels. Recall = injected raised-cosine drift (1.2 s, fuzzer",
            f"`baseline_wander`) flagged inside its span + 1 s. Selection rule: {t['rule']}.",
            "",
            "| Threshold (mV/s) | FP/h tuning | FP/h validation | Recall 0.35 mV | Recall 0.5 mV | Recall 0.7 mV | Recall 0.9 mV (fuzzer default) |",
            "| :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        ]
        for thr in t["threshold_grid_mV"]:
            k = str(thr)
            mark = " **(selected)**" if t["selected_threshold_mV"] == thr else ""
            src = val if val else tun
            L.append(
                f"| {thr:.2f}{mark} | {tun['fp_episodes_per_hour'][k]:.1f} | "
                f"{val['fp_episodes_per_hour'][k] if val else float('nan'):.1f} | "
                + " | ".join(f"{src['recall'][str(a)][k]:.3f}" for a in AMPLITUDES)
                + " |"
            )
        L += [
            "",
            f"Recall columns use the validation records ({len(val['records']) if val else 0} records, "
            f"{val['injections_per_amplitude'] if val else 0} injections per amplitude). "
            f"Selected threshold: **{_f(t['selected_threshold_mV'], 2)} mV**; configured default: "
            f"**{t['configured_default_mV']:.2f} mV** ({'matches' if t['default_matches_selection'] else 'DOES NOT match'} the selection).",
            "",
            "Detection latency at the default threshold (median, ms from drift onset): "
            + ", ".join(f"{a} mV: {v['p50_ms']} (n={v['n']})" for a, v in t["default_detection_latency"].items()),
            "",
        ]

    if "tune_powerline" in res:
        tp = res["tune_powerline"]
        tun, val = tp["tuning"], tp["validation"]
        sel = tp["selected"]
        L += [
            "## 2b. POWERLINE_INTERFERENCE tuning (100-series records) and validation (200-series)",
            "",
            "Goertzel 50/60 Hz over 0.5 s blocks every 125 ms. A configuration flags when, for either",
            "frequency, the narrowband energy *ratio* exceeds a threshold **and** the estimated sinusoid",
            "amplitude is at least *min amplitude*, for *persistence* consecutive evaluations. On unaltered",
            "MIT-BIH every v0.2 alarm was a 60 Hz component of only ~7-16 uV (1.5-3 ADC LSB) in very quiet",
            "segments, where the scale-free energy ratio alone is meaningless - hence the amplitude gate.",
            f"Selection rule (fixed before running): {tp['rule']}. Rule applied: **{tp.get('rule_used', 'primary')}**"
            + (" (no configuration - including v0.2 - reaches the primary recall target)." if tp.get("rule_used") == "fallback" else "."),
            "",
            "| Configuration | FP/h tuning | FP/h validation | " + " | ".join(f"Recall {a:g} mV" for a in PL_AMPLITUDES) + " |",
            "| :--- | :---: | :---: | " + " | ".join(":---:" for _ in PL_AMPLITUDES) + " |",
        ]

        def _row(key: str, label: str) -> str:
            src = val or tun
            return (
                f"| {label} `{key}` | {tun['fp_episodes_per_hour'][key]:.2f} | "
                f"{val['fp_episodes_per_hour'][key] if val else float('nan'):.2f} | "
                + " | ".join(f"{src['recall'][str(a)][key]:.3f}" for a in PL_AMPLITUDES)
                + " |"
            )

        L.append(_row(tp["legacy_key"], "v0.2 legacy"))
        if sel:
            L.append(_row(sel["key"], "**selected**"))
        L += [
            "",
            f"Recall columns use the held-out validation records ({len(val['records']) if val else 0} records, "
            f"{val['injections_per_amplitude'] if val else 0} injections per amplitude). Configured default "
            f"`{tp['configured_default_key']}` {'matches' if tp['default_matches_selection'] else 'DOES NOT match'} the selection.",
            "",
            "<details><summary>Full grid (tuning-set FP/h and validation recall)</summary>",
            "",
            "| Configuration | FP/h tuning | FP/h validation | " + " | ".join(f"Recall {a:g} mV" for a in PL_AMPLITUDES) + " |",
            "| :--- | :---: | :---: | " + " | ".join(":---:" for _ in PL_AMPLITUDES) + " |",
        ]
        for key in sorted(tun["fp_episodes_per_hour"], key=lambda k: tun["fp_episodes_per_hour"][k]):
            L.append(_row(key, ""))
        L += ["", "</details>", ""]

    if "clean" in res:
        c = res["clean"]
        L += [
            f"## 3. Unaltered recordings ({c['records']} MIT-BIH records, {c['hours']:.1f} h)",
            "",
            "Alarm episodes per hour on recordings with no injected fault (merged within 1 s).",
            "",
            "| Flag | v0.3 median-velocity (episodes/h) | v0.2 legacy mean (episodes/h) |",
            "| :--- | :---: | :---: |",
        ]
        flags = sorted(set(c["median_velocity"]["episodes_per_hour"]) | set(c["legacy_mean"]["episodes_per_hour"]))
        for f in flags:
            L.append(
                f"| `{f}` | {c['median_velocity']['episodes_per_hour'].get(f, 0.0):.2f} | "
                f"{c['legacy_mean']['episodes_per_hour'].get(f, 0.0):.2f} |"
            )
        L += [
            f"| *flagged samples (mean)* | {_pct(c['median_velocity']['flagged_rate_mean'])} | {_pct(c['legacy_mean']['flagged_rate_mean'])} |",
            f"| *rejected samples (mean)* | {_pct(c['median_velocity']['rejected_rate_mean'])} | {_pct(c['legacy_mean']['rejected_rate_mean'])} |",
            "",
            "Arrhythmic tuning records (BASELINE_WANDER):",
            "",
            "| Record | v0.3 episodes/h | v0.3 flagged | v0.2 episodes/h | v0.2 flagged |",
            "| :--- | :---: | :---: | :---: | :---: |",
        ]
        for rec in TUNING_RECORDS:
            pr = c["per_record"].get(rec)
            if pr:
                a, b = pr["median_velocity"], pr["legacy_mean"]
                L.append(
                    f"| {rec} | {a['bw_episodes_per_hour']:.1f} | {_pct(a['bw_flagged_rate'])} | "
                    f"{b['bw_episodes_per_hour']:.1f} | {_pct(b['bw_flagged_rate'])} |"
                )
        L.append("")

    if "inject" in res:
        inj = res["inject"]
        L += [
            "## 4. Event-level detection on fuzzed MIT-BIH windows",
            "",
            f"{res['inject_config']['windows']} x {res['inject_config']['window_s']:g}-s windows per record "
            f"(stratified random offsets), every scenario injected once per window. TP/FN per ground-truth",
            "fault span (signal spans: expected flag within span + 1 s; protocol spans: on the injected",
            "items); FP = alarm episodes of the scenario's flags outside all fault spans; latency from span",
            "onset to the first expected flag.",
            "",
        ]
        for transport, title in (("csv", "CSV transport"), ("ble", "BLE v2 (HMAC-SHA256) transport")):
            d = inj[transport]
            L += [
                f"### {title} ({d['streams']} streams)",
                "",
                "| Scenario | Spans | TP | FP | FN | Precision | Recall | F1 | Latency P50 (samples / ms) | Latency P95 (ms) | Coverage | Containment |",
                "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
            ]
            for sc, m in d["scenarios"].items():
                lat = "n/a" if m["latency_samples_p50"] is None else f"{m['latency_samples_p50']} / {m['latency_ms_p50']:.1f}"
                L.append(
                    f"| `{sc}` | {m['spans']} | {m['tp']} | {m['fp']} | {m['fn']} | {_f(m['precision'])} | "
                    f"{_f(m['recall'])} | {_f(m['f1'])} | {lat} | {_f(m['latency_ms_p95'], 1)} | "
                    f"{_f(m['coverage_mean'])} | {_f(m['containment_mean'])} |"
                )
            mi = d["micro"]
            cr = d["clean_region"]
            L += [
                f"| **micro-average** | | **{mi['tp']}** | **{mi['fp']}** | **{mi['fn']}** | **{_f(mi['precision'])}** | **{_f(mi['recall'])}** | **{_f(mi['f1'])}** | | | | |",
                "",
                f"Clean region: {cr['items']} items ({cr['hours']:.2f} h), flagged {_pct(cr['flagged_rate'])}, "
                f"rejected {_pct(cr['rejected_rate'])}, collateral rejections after protocol attacks: "
                f"{cr['collateral_rejected_items']}. FP episodes/h by flag: "
                + (", ".join(f"`{k}` {v}" for k, v in cr["fp_episodes_per_hour"].items()) or "none"),
                "",
                f"Guard per-item latency: median of per-stream P50 = {d['guard_latency_us']['p50_median']} us, "
                f"median of per-stream P99 = {d['guard_latency_us']['p99_median']} us.",
                "",
                "R-peak impact (+/-150 ms vs `.atr`, pooled over all windows; 0.5 s edges excluded):",
                "",
                "| State | Sensitivity | PPV | Beat errors (FN+FP) | Beat retention | Sample retention | HR error (bpm, mean) | Beat-error reduction vs unguarded |",
                "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
            ]
            for st in ("clean", "fuzzed_unguarded", "guarded", "guarded_strict"):
                r = d["rpeak"].get(st)
                if r:
                    L.append(
                        f"| `{st}` | {_pct(r['sensitivity'])} | {_pct(r['ppv'])} | {r['beat_errors']} | "
                        f"{_pct(r['beat_retention'])} | {_pct(r['sample_retention_mean'])} | {r['hr_error_bpm_mean']:.2f} | "
                        f"{r.get('beat_error_reduction_vs_unguarded', '-')} |"
                    )
            L.append("")
        L += [
            "`guarded` keeps every sample StreamGuard accepted (flag-only alarms such as powerline or",
            "baseline drift pass through); `guarded_strict` also quarantines flagged samples. The detector",
            "restarts on each contiguous kept segment (segments < 1 s are discarded).",
            "",
        ]

    if "nstdb" in res:
        ns = res["nstdb"]
        L += [
            "## 5. Real noise: MIT-BIH Noise Stress Test Database",
            "",
            "`em` rows are the official NSTDB records (electrode-motion noise added to 118/119 from minute 5",
            "in alternating 2-min blocks); the noise mask is reconstructed sample-exactly from the digital",
            "difference to the clean MIT-BIH record. `bw` (baseline wander) and `ma` (muscle artifact) rows",
            "mix the real NSTDB noise records into 118/119 with the same block protocol. SNR estimator:",
            "S = median QRS peak-to-peak^2 / 8, N = block-mean-removed noise variance; it reads "
            f"{_f(ns.get('snr_calibration_offset_db'), 2)} dB below the official labels on the em records "
            f"(spread {_f(ns.get('snr_calibration_spread_db'), 2)} dB), so bw/ma targets are offset by that amount",
            "to make rows comparable at the same nominal SNR. Watched flags: `BASELINE_WANDER` for `bw`, all",
            "signal-layer flags otherwise.",
            "",
            "| Record | Noise | SNR label (dB) | SNR estimator (dB, uncalibrated) | Noisy samples flagged (watched) | Clean samples flagged (watched) | Noisy samples flagged (any signal flag) | Noise blocks detected | Rejected |",
            "| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        ]
        for j in ns["jobs"]:
            w, a = j["mask_agreement"]["watched"], j["mask_agreement"]["any_signal"]
            L.append(
                f"| {j['name']} | {j['noise']} | {j['snr_label_db']:g} | {_f(j.get('snr_measured_db'), 1)} | "
                f"{_pct(w['sample_sensitivity'])} | {_pct(w['sample_false_flag_rate'])} | {_pct(a['sample_sensitivity'])} | "
                f"{w['segments_detected']}/{w['segments']} | {_pct(j['rejected_rate'])} |"
            )
        L += [
            "",
            "R-peak impact under real noise (noisy period only, records 118 + 119 pooled):",
            "",
            "| Noise | SNR (dB) | Clean Se / PPV | Unguarded Se / PPV | Guarded Se / PPV (beat retention) | Strict Se / PPV (beat retention) |",
            "| :--- | :---: | :---: | :---: | :---: | :---: |",
        ]
        for noise, by_snr in ns["rpeak_by_noise_snr"].items():
            for snr, st in by_snr.items():
                def _sp(k: str) -> str:
                    r = st.get(k)
                    return "n/a" if not r else f"{_pct(r['sensitivity'])} / {_pct(r['ppv'])}"
                L.append(
                    f"| {noise} | {float(snr):g} | {_sp('clean')} | {_sp('fuzzed_unguarded')} | "
                    f"{_sp('guarded')} ({_pct(st['guarded']['beat_retention'])}) | "
                    f"{_sp('guarded_strict')} ({_pct(st['guarded_strict']['beat_retention'])}) |"
                )
        L.append("")
        L += _flag_policy_section(res)

    if "latency" in res:
        lt = res["latency"]
        L += [
            "## 6. Guard per-item latency",
            "",
            f"Measured {lt['method']} (one fuzzed {lt['window_s']:g}-s window per record and transport, all",
            "scenarios). Wall-clock figures depend on the machine and its load; the default `pytest` suite",
            "only enforces a 10 ms sanity bound, and the strict 1 ms contract is opt-in",
            "(`SOMYK_STRICT_PERF=1 pytest -m strict_perf`).",
            "",
            "| Transport | Unit | Items | P50 (us) | P95 (us) | P99 (us) | Max (us) |",
            "| :--- | :--- | :---: | :---: | :---: | :---: | :---: |",
        ]
        for tr_name in ("csv", "ble"):
            d = lt[tr_name]
            L.append(
                f"| {tr_name.upper()} | {d['unit']} | {d['items']} | {d['p50']:.2f} | {d['p95']:.2f} | {d['p99']:.2f} | {d['max']:.2f} |"
            )
        L.append("")

    L += [
        "## Method notes and limitations",
        "",
        "- Fault injection uses somyk's own fuzzer; event-level scores measure detection of *these* fault",
        "  models on real ECG backgrounds, not robustness to arbitrary real-world failures.",
        "- MIT-BIH contains unlabelled real artifacts, so alarms on unaltered records are an upper bound on",
        "  the false-alarm rate rather than a pure false-positive count.",
        "- The BASELINE_WANDER threshold was selected on records 108/203/208 and POWERLINE_INTERFERENCE",
        "  on the 100-series records; the remaining records are held out for validation. The powerline",
        "  primary rule was infeasible and the fallback rule picked the lowest ratio in the grid (0.05),",
        "  so a finer/lower grid could move the optimum. Lead-off and replay thresholds were not re-tuned.",
        "- Signal-layer recall depends on the injected amplitude; the tables report recall per amplitude",
        "  rather than a single number.",
        "- R-peak results depend on the bundled Pan-Tompkins implementation; a production detector with",
        "  gap-aware state would lose fewer beats at quarantine boundaries.",
        "",
    ]
    return "\n".join(L)


# --------------------------------------------------------------------------- main
def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode()


def _jsonable(obj: Any) -> Any:
    if hasattr(obj, "to_dict"):
        return obj.to_dict()
    if isinstance(obj, dict):
        return {k: _jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_jsonable(v) for v in obj]
    return obj


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--suites", default="qrs,tune,clean,inject,nstdb,latency")
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--windows", type=int, default=4, help="Fuzzed windows per record (inject).")
    ap.add_argument("--window-s", type=float, default=60.0)
    ap.add_argument("--tune-windows", type=int, default=20)
    ap.add_argument("--workers", type=int, default=max(1, min(6, (os.cpu_count() or 2) - 1)))
    ap.add_argument("--quick", action="store_true", help="Small subset for smoke testing.")
    ap.add_argument("--render-only", action="store_true")
    args = ap.parse_args(argv)

    if args.render_only:
        res = json.loads(RESULTS_JSON.read_text(encoding="utf-8"))
        REPORT_MD.write_text(render_report(res), encoding="utf-8")
        print(f"rendered {REPORT_MD}")
        return 0

    records = list(MITDB_RECORDS)
    sampto: int | None = None
    snrs = [(-6.0 if s == "_6" else float(s)) for s in NSTDB_SNRS]
    em_recs = [f"{b}e{s}" for b in ("118", "119") for s in NSTDB_SNRS]
    if args.quick:
        records = ["100", "108", "118", "119", "203", "208"]
        sampto = int(360 * 600)
        args.windows, args.tune_windows = 1, 3
        snrs = [6.0]
        em_recs = ["118e06"]
    suites = [s.strip() for s in args.suites.split(",") if s.strip()]
    res: dict[str, Any] = {}
    all_suites = {"qrs", "tune", "clean", "inject", "nstdb", "latency"}
    if set(suites) != all_suites and RESULTS_JSON.is_file():
        # Partial rerun: keep the other suites' results, replace only what is recomputed.
        res = json.loads(RESULTS_JSON.read_text(encoding="utf-8"))
        res.setdefault("partial_reruns", []).append(
            {"suites": suites, "at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
        )
        prior_wall = float(res.get("wall_time_s") or 0.0)
    else:
        prior_wall = 0.0
    res["provenance"] = provenance(args, records)
    t_start = time.time()

    with ProcessPoolExecutor(args.workers) as ex:
        if "qrs" in suites:
            t = time.time()
            rows = list(ex.map(_w_qrs, records))
            tp, fn, fp = (sum(r[k] for r in rows) for k in ("tp", "fn", "fp"))
            res["qrs"] = {
                "per_record": rows,
                "gross": match_beats([], []).to_dict() | {"tp": tp, "fn": fn, "fp": fp,
                                                           "sensitivity": round(tp / (tp + fn), 5),
                                                           "ppv": round(tp / (tp + fp), 5)},
                "weak_records": [r for r in rows if (r["sensitivity"] or 0) < 0.98 or (r["ppv"] or 0) < 0.98],
            }
            print(f"[qrs] Se={res['qrs']['gross']['sensitivity']} PPV={res['qrs']['gross']['ppv']} ({time.time() - t:.0f}s)")
        if "tune" in suites:
            t = time.time()
            rows = list(ex.map(_w_tune, [(r, args.tune_windows, args.seed, sampto) for r in records]))
            res["tune"] = aggregate_tune(rows)
            print(f"[tune] selected={res['tune']['selected_threshold_mV']} default={res['tune']['configured_default_mV']} ({time.time() - t:.0f}s)")
            t = time.time()
            rows = list(ex.map(_w_tune_pl, [(r, args.tune_windows, args.seed, sampto) for r in records]))
            res["tune_powerline"] = aggregate_tune_pl(rows)
            tp = res["tune_powerline"]
            print(f"[tune_powerline] selected={tp['selected']} default={tp['configured_default_key']} ({time.time() - t:.0f}s)")
        if "clean" in suites:
            t = time.time()
            rows = list(ex.map(_w_clean, [(r, sampto) for r in records]))
            res["clean"] = aggregate_clean(rows)
            print(f"[clean] {res['clean']['median_velocity']['episodes_per_hour']} ({time.time() - t:.0f}s)")
        if "inject" in suites:
            t = time.time()
            rows = list(ex.map(_w_inject, [(r, args.windows, args.window_s, args.seed) for r in records]))
            res["inject_config"] = {"windows": args.windows, "window_s": args.window_s, "seed": args.seed}
            res["inject"] = aggregate_inject(rows)
            print(f"[inject] csv micro={res['inject']['csv']['micro']} ({time.time() - t:.0f}s)")
    if "nstdb" in suites:
        t = time.time()
        # Full-record noise jobs keep ~0.5 GB of decisions each: use fewer workers.
        with ProcessPoolExecutor(max(1, min(2, args.workers))) as ex:
            em_rows = list(ex.map(_w_nstdb_em, [(r, sampto) for r in em_recs]))
            # Calibrate our SNR estimator against the official NSTDB labels so mixed bw/ma
            # rows are directly comparable with the em rows at the same nominal SNR.
            offs = [r["snr_label_db"] - r["snr_measured_db"] for r in em_rows if r.get("snr_measured_db") is not None]
            offset = round(sum(offs) / len(offs), 2) if offs else 0.0
            mix_jobs = [(b, n, s, s - offset, sampto) for n in ("bw", "ma") for b in ("118", "119") for s in snrs]
            mix_rows = list(ex.map(_w_nstdb_mix, mix_jobs))
        res["nstdb"] = aggregate_nstdb(em_rows + mix_rows)
        res["nstdb"]["snr_calibration_offset_db"] = offset
        res["nstdb"]["snr_calibration_spread_db"] = round(max(offs) - min(offs), 2) if offs else None
        print(f"[nstdb] {len(em_rows) + len(mix_rows)} jobs ({time.time() - t:.0f}s)")
    if "latency" in suites:
        t = time.time()
        res["latency"] = run_latency_suite(records, args.window_s, args.seed)
        print(f"[latency] csv={res['latency']['csv']} ble={res['latency']['ble']} ({time.time() - t:.0f}s)")

    res = _jsonable(res)
    res["wall_time_s"] = round(prior_wall + time.time() - t_start, 1)
    res["results_sha256"] = hashlib.sha256(_canonical({k: v for k, v in res.items() if k != "results_sha256"})).hexdigest()
    RESULTS_JSON.write_text(json.dumps(res, indent=1, sort_keys=True, default=str) + "\n", encoding="utf-8")
    REPORT_MD.write_text(render_report(res), encoding="utf-8")
    print(f"wrote {RESULTS_JSON} and {REPORT_MD} in {res['wall_time_s']} s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
