"""Tests for ground-truth fault spans, event-level metrics, QRS detection and R-peak impact."""
from __future__ import annotations

import math
import random

import pytest

from somyk.audit import build_audit_report
from somyk.clinical import evaluate_rpeak_impact
from somyk.evaluation import (
    clean_region_summary,
    evaluate_detection,
    mask_agreement,
    prf,
    scenario_metrics,
)
from somyk.fuzzer import FaultSpan, FuzzConfig, fuzz_stream
from somyk.guard import BaselineWanderTracker, GuardConfig, GuardDecision, GuardFlag, StreamGuard
from somyk.protocol import Sample, unpack_ble_frame
from somyk.qrs import detect_qrs, match_beats

FS = 360.0
# MIT-BIH record 100 beat annotations (samples) inside the bundled 8-s excerpt.
REF_BEATS_100 = (77, 370, 662, 946, 1231, 1515, 1809, 2044, 2402, 2706)
BW = GuardFlag.BASELINE_WANDER.value


def _dec(i: int, flags: tuple[str, ...] = (), accepted: bool = True) -> GuardDecision:
    return GuardDecision(frame_index=i, seq=i, time_s=i / FS, accepted=accepted, flags=flags, latency_us=1.0)


# --------------------------------------------------------------------------- fault spans
def test_csv_fault_spans_point_at_injected_items(mit_bih_data: tuple) -> None:
    samples, fs_hz, _ = mit_bih_data
    res = fuzz_stream(samples, "all", FuzzConfig(seed=7), fs_hz=fs_hz)
    wire = [str(x) for x in res.wire_items]
    spans = {(sp.scenario, sp.layer): sp for sp in res.fault_spans}
    assert len(res.fault_spans) == len(res.events) == 10

    csv_sp = spans[("csv_injection", "protocol")]
    assert all(("cmd" in w) or (";" in w) or ("EXTRA_COL" in w) for w in wire[csv_sp.wire_start:csv_sp.wire_end])
    nan_sp = spans[("nan_inf", "protocol")]
    assert all(("nan" in w) or ("inf" in w) for w in wire[nan_sp.wire_start:nan_sp.wire_end])
    trunc_sp = spans[("truncated_frame", "protocol")]
    for w in wire[trunc_sp.wire_start:trunc_sp.wire_end]:
        parts = w.split(",")
        assert len(parts) < 3 or parts[-1] == ""
    ooo_sp = spans[("out_of_order_timestamp", "protocol")]
    prev_t = float(wire[ooo_sp.wire_start - 1].split(",")[1])
    assert float(wire[ooo_sp.wire_start].split(",")[1]) < prev_t
    dup_sp = spans[("window_replay", "protocol")]
    assert wire[dup_sp.wire_start] in wire[: dup_sp.wire_start - 1]

    # Items just outside each inserted protocol span are canonical clean rows.
    for sp in res.fault_spans:
        if sp.layer == "signal" or sp.scenario == "packet_drop_burst":
            continue
        for w in (wire[sp.wire_start - 1], wire[sp.wire_end]):
            seq, t, v = w.split(",")
            assert int(seq) >= 0 and math.isfinite(float(t)) and math.isfinite(float(v))
        assert sp.start_sample == sp.end_sample  # insertion occupies no clean samples
        assert int(wire[sp.wire_end].split(",")[0]) == sp.start_sample

    drop = spans[("packet_drop_burst", "protocol")]
    assert drop.end_sample - drop.start_sample == 20
    assert int(wire[drop.wire_start].split(",")[0]) == drop.end_sample
    assert int(wire[drop.wire_start - 1].split(",")[0]) == drop.start_sample - 1


def test_signal_fault_spans_times_and_ble_coordinates(mit_bih_data: tuple) -> None:
    samples, fs_hz, _ = mit_bih_data
    key = b"span-key"
    res = fuzz_stream(samples, "all", FuzzConfig(seed=3, transport="ble", auth_key=key), fs_hz=fs_hz)
    assert res.samples_per_frame == 10
    for sp in res.fault_spans:
        assert isinstance(sp, FaultSpan)
        assert sp.start_time_s == pytest.approx(samples[0].time_s + sp.start_sample / fs_hz)
        assert sp.end_time_s >= sp.start_time_s
        if sp.layer == "signal":
            frame = unpack_ble_frame(bytes(res.wire_items[sp.wire_start]), auth_key=key)
            assert frame.seq * 10 <= sp.start_sample < (frame.seq + 1) * 10
    spoof = next(sp for sp in res.fault_spans if sp.scenario == "mac_spoof")
    assert spoof.wire_end - spoof.wire_start == 2


# --------------------------------------------------------------------------- metrics
def test_event_metrics_tp_fp_fn_latency_and_episodes() -> None:
    n = 5000
    flags: dict[int, tuple[str, ...]] = {}
    for i in range(150, 161):
        flags[i] = (BW,)  # inside span -> TP, latency 50 samples
    for i in list(range(1000, 1011)) + [1100]:
        flags[i] = (BW,)  # one FP episode (gap < 1 s)
    flags[3000] = (BW,)  # second FP episode
    decisions = [_dec(i, flags.get(i, ())) for i in range(n)]
    span = FaultSpan("baseline_wander", 100, 200, 100 / FS, 200 / FS, "signal", 100, 200)
    ev = evaluate_detection([span], decisions, fs_hz=FS, tolerance_s=1.0)

    sc = ev.spans[0]
    assert sc.detected and sc.latency_samples == 50
    assert sc.latency_ms == pytest.approx(1000.0 * 50 / FS)
    assert sc.coverage == pytest.approx(11 / 100)
    assert ev.fp_episodes == {BW: 2}

    m = scenario_metrics([ev], ["baseline_wander"])["baseline_wander"]
    assert (m["tp"], m["fp"], m["fn"]) == (1, 2, 0)
    assert m["precision"] == pytest.approx(1 / 3, abs=1e-4)
    assert m["recall"] == 1.0
    assert m["f1"] == pytest.approx(0.5, abs=1e-4)
    assert m["latency_samples_p50"] == 50

    clean = clean_region_summary([ev])
    assert clean["flagged_items"] == 13 and clean["rejected_items"] == 0


def test_event_metrics_miss_outside_tolerance_counts_fn_and_fp() -> None:
    decisions = [_dec(i, (BW,) if i == 200 + 400 else ()) for i in range(2000)]
    span = FaultSpan("baseline_wander", 100, 200, 0.0, 0.0, "signal", 100, 200)
    ev = evaluate_detection([span], decisions, fs_hz=FS, tolerance_s=1.0)  # tol = 360 items
    m = scenario_metrics([ev])["baseline_wander"]
    assert (m["tp"], m["fp"], m["fn"]) == (0, 1, 1)
    assert m["recall"] == 0.0 and m["precision"] == 0.0


def test_all_mode_requires_every_flag_and_protocol_containment() -> None:
    flat = GuardFlag.LEAD_OFF_FLATLINE.value
    sat = GuardFlag.LEAD_OFF_SATURATION.value
    lead = FaultSpan("lead_off", 10, 60, 0.0, 0.0, "signal", 10, 60)
    only_flat = [_dec(i, (flat,) if 20 <= i < 30 else ()) for i in range(100)]
    assert not evaluate_detection([lead], only_flat, fs_hz=FS).spans[0].detected
    both = [_dec(i, (flat,) if 20 <= i < 30 else ((sat,) if 40 <= i < 50 else ())) for i in range(100)]
    assert evaluate_detection([lead], both, fs_hz=FS).spans[0].detected

    nan = FaultSpan("nan_inf", 50, 50, 0.0, 0.0, "protocol", 50, 54)
    nf = GuardFlag.NAN_INF_VALUE.value
    decs = [_dec(i, (nf,) if 50 <= i < 53 else (), accepted=not (50 <= i < 53)) for i in range(100)]
    sc = evaluate_detection([nan], decs, fs_hz=FS).spans[0]
    assert sc.detected and sc.containment == pytest.approx(0.75)


def test_prf_undefined_cases() -> None:
    assert prf(0, 0, 0) == {"precision": None, "recall": None, "f1": None}
    assert prf(3, 1, 0)["precision"] == 0.75


def test_audit_report_status_is_event_level(mit_bih_data: tuple) -> None:
    samples, fs_hz, sha = mit_bih_data
    res = fuzz_stream(samples, "all", FuzzConfig(seed=42), fs_hz=fs_hz)
    decisions, sanitized, metrics = StreamGuard(GuardConfig.for_fs(fs_hz)).process_stream(res.wire_items)
    pw = GuardFlag.POWERLINE_INTERFERENCE.value
    span = next(sp for sp in res.fault_spans if sp.scenario == "powerline_interference")
    # Strip the powerline flag only inside its true span (+tolerance) and re-add it far away:
    # the legacy global check would still say DETECTED; event-level scoring must not.
    tampered = []
    for i, d in enumerate(decisions):
        flags = tuple(f for f in d.flags if not (f == pw and span.wire_start <= i < span.wire_end + 400))
        if i == len(decisions) - 50:
            flags = flags + (pw,)
        tampered.append(GuardDecision(d.frame_index, d.seq, d.time_s, d.accepted, flags, d.latency_us, d.detail, d.samples))
    report = build_audit_report(
        input_path="x", input_sha256=sha, mutated_stream_sha256=res.mutated_sha256, transport="csv",
        seed=42, fs_hz=fs_hz, scenarios=res.scenarios, sample_count=len(samples), events=res.events,
        decisions=tampered, sanitized_samples=sanitized, metrics=metrics, fault_spans=res.fault_spans,
    )
    rows = {r["scenario"]: r for r in report["scenario_verification"]}
    assert rows["powerline_interference"]["status"] == "MISSED"
    assert rows["powerline_interference"]["fn"] == 1 and rows["powerline_interference"]["fp"] >= 1
    assert rows["lead_off"]["status"] == "DETECTED" and rows["lead_off"]["precision"] == 1.0
    assert report["schema_version"] == "1.2.0"
    assert len(report["fault_spans"]) == len(res.fault_spans)


def test_mask_agreement_counts_segments() -> None:
    mask = [False] * 10 + [True] * 10 + [False] * 10 + [True] * 10
    decisions = [_dec(i, (BW,) if i in (12, 25) else ()) for i in range(40)]
    m = mask_agreement(decisions, mask)
    assert m.segments == 2 and m.segments_detected == 1
    assert m.noisy_flagged == 1 and m.clean_flagged == 1
    assert m.sensitivity == pytest.approx(0.05)


# --------------------------------------------------------------------------- QRS / clinical
def test_detect_qrs_matches_mit_bih_annotations(mit_bih_data: tuple) -> None:
    samples, fs_hz, _ = mit_bih_data
    peaks = detect_qrs([s.ecg_mV for s in samples], fs_hz)
    m = match_beats([b / fs_hz for b in REF_BEATS_100], [p / fs_hz for p in peaks])
    assert (m.tp, m.fn, m.fp) == (10, 0, 0)
    assert all(abs(p - r) <= 10 for p, r in zip(peaks, REF_BEATS_100))


def test_match_beats_tolerance_and_nonfinite() -> None:
    m = match_beats([1.0, 2.0, 3.0], [1.149, 2.16, 3.0, float("nan")], tol_s=0.150)
    assert (m.tp, m.fn, m.fp) == (2, 1, 2)
    assert m.sensitivity == pytest.approx(2 / 3) and m.ppv == pytest.approx(0.5)
    assert match_beats([], []).sensitivity is None


def test_rpeak_impact_three_states_and_retention(mit_bih_data: tuple) -> None:
    samples, fs_hz, _ = mit_bih_data
    ref = [b / fs_hz for b in REF_BEATS_100]
    res = fuzz_stream(samples, "all", FuzzConfig(seed=42), fs_hz=fs_hz)
    decisions, _, _ = StreamGuard(GuardConfig.for_fs(fs_hz)).process_stream(res.wire_items)
    rep = evaluate_rpeak_impact(samples, res.wire_items, decisions, "csv", fs_hz, ref)
    st = rep.states
    assert set(st) == {"clean", "fuzzed_unguarded", "guarded", "guarded_strict"}
    assert st["clean"].match.sensitivity == 1.0 and st["clean"].match.ppv == 1.0
    assert st["clean"].sample_retention == pytest.approx(1.0)
    assert st["guarded_strict"].sample_retention < st["guarded"].sample_retention <= 1.0
    assert st["guarded_strict"].beat_retention <= st["guarded"].beat_retention
    assert st["guarded"].match.ppv >= st["fuzzed_unguarded"].match.ppv
    d = rep.to_dict()
    assert set(d["error_reduction"]) == {"guarded", "guarded_strict"}
    assert d["ref_beats"] == sum(1 for t in ref if rep.eval_start_s <= t < rep.eval_end_s)


# --------------------------------------------------------------------------- guard detectors
def test_baseline_tracker_ignores_qrs_and_flags_drift(clean_synthetic_samples: list[Sample]) -> None:
    vals = [s.ecg_mV for s in clean_synthetic_samples] * 5  # 10 s of QRS-like beats
    tr = BaselineWanderTracker(FS)
    vel = [v for v in map(tr.update, vals) if v is not None]
    assert vel and max(vel) < 0.1
    drift = [v + (0.8 if i > 1800 else 0.0) for i, v in enumerate(vals)]
    tr2 = BaselineWanderTracker(FS)
    assert max(v for v in map(tr2.update, drift) if v is not None) > 0.6


def test_guard_no_baseline_flags_on_clean_synthetic(clean_synthetic_samples: list[Sample]) -> None:
    samples = [Sample(i, round(i / FS, 6), s.ecg_mV) for i, s in enumerate(clean_synthetic_samples * 5)]
    g = StreamGuard(GuardConfig.for_fs(FS))
    lines = [f"{s.seq},{s.time_s:.6f},{s.ecg_mV:.5f}" for s in samples]
    flags = {f for ln in lines for f in g.process_csv_line(ln).flags}
    assert BW not in flags


def test_replay_memory_scales_with_fs() -> None:
    rng = random.Random(5)
    walk, v = [], 0.0
    for _ in range(int(40 * FS)):
        v = 0.97 * v + rng.gauss(0.0, 0.05)
        walk.append(round(v, 3))
    src = int(1 * FS)
    dst = int(30 * FS)  # ~10 400 samples later: beyond the legacy 4096-digest memory
    walk[dst:dst + 180] = walk[src:src + 180]
    lines = [f"{i},{i / FS:.6f},{x:.5f}" for i, x in enumerate(walk)]

    def _replays(cfg: GuardConfig) -> int:
        g = StreamGuard(cfg)
        return sum(GuardFlag.WINDOW_REPLAY.value in g.process_csv_line(ln).flags for ln in lines)

    assert _replays(GuardConfig.for_fs(FS)) > 0
    assert _replays(GuardConfig.for_fs(FS, replay_max_history=4096)) == 0


# --------------------------------------------------------------------------- powerline detector
def test_powerline_tracker_amplitude_estimate() -> None:
    from somyk.guard import PowerlineTracker

    tr = PowerlineTracker(FS, (50.0, 60.0), block_size=180, step=45)
    res = None
    for i in range(360):
        r = tr.update(0.1 * math.sin(2.0 * math.pi * 60.0 * i / FS + 0.3))
        res = r or res
    assert res is not None
    (r50, a50), (r60, a60) = res
    assert a60 == pytest.approx(0.1, rel=0.02)
    assert r60 == pytest.approx(1.0, abs=0.02)
    assert a50 < 0.01


def _hum_flags(cfg: GuardConfig, amp_mV: float) -> int:
    rng = random.Random(11)
    g = StreamGuard(cfg)
    n = int(4 * FS)
    count = 0
    for i in range(n):
        # quiet baseline (5 uV noise) + optional mains residue
        v = rng.gauss(0.0, 0.005) + amp_mV * math.sin(2.0 * math.pi * 60.0 * i / FS)
        count += GuardFlag.POWERLINE_INTERFERENCE.value in g.process_csv_line(f"{i},{i / FS:.6f},{v:.5f}").flags
    return count


def test_powerline_amplitude_gate_ignores_microvolt_residue() -> None:
    # v0.2 (ratio 0.25, no amplitude gate) alarms on ~12 uV mains residue in a quiet trace,
    # which is what produced its ~40 alarms/h on unaltered MIT-BIH records.
    legacy = GuardConfig.for_fs(FS, powerline_ratio_threshold=0.25, powerline_min_amplitude_mV=0.0)
    assert _hum_flags(legacy, 0.012) > 0
    assert _hum_flags(GuardConfig.for_fs(FS), 0.012) == 0
    assert _hum_flags(GuardConfig.for_fs(FS), 0.1) > 0


def test_powerline_detects_small_hum_on_real_ecg(mit_bih_data: tuple) -> None:
    samples, fs_hz, _ = mit_bih_data
    res = fuzz_stream(samples, "powerline_interference", FuzzConfig(seed=1, powerline_amp_mV=0.1), fs_hz=fs_hz)
    decisions, _, _ = StreamGuard(GuardConfig.for_fs(fs_hz)).process_stream(res.wire_items)
    ev = evaluate_detection(res.fault_spans, decisions, fs_hz=fs_hz)
    assert ev.spans[0].detected
    clean, _, _ = StreamGuard(GuardConfig.for_fs(fs_hz)).process_stream([f"{s.seq},{s.time_s:.6f},{s.ecg_mV:.5f}" for s in samples])
    assert not any(GuardFlag.POWERLINE_INTERFERENCE.value in d.flags for d in clean)
