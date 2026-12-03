"""Event-level detection metrics for StreamGuard against fuzzer ground-truth fault spans.

Every injected fault is a :class:`~somyk.fuzzer.FaultSpan`. For each scenario we count:

* **TP** - spans where an expected flag fired on the span's own wire items (signal spans
  get a short post-span tolerance because sliding-window detectors lag; protocol spans
  must be flagged on the injected items themselves),
* **FN** - spans with no expected flag,
* **FP** - *alarm episodes* of the scenario's expected flags on wire items that lie
  outside every fault span (+tolerance) and outside the short collateral window that
  follows protocol attacks. Consecutive flagged items closer than ``episode_merge_s``
  form one episode, so a single drift excursion counts once, not per sample.

Precision = TP/(TP+FP), Recall = TP/(TP+FN), F1 = harmonic mean. Detection latency is
measured from span onset to the first expected flag, in samples and milliseconds.
Pure standard library, like the rest of ``somyk``.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Sequence

from somyk.fuzzer import FaultSpan
from somyk.guard import GuardDecision, GuardFlag

SIGNAL_FLAGS: tuple[str, ...] = (
    GuardFlag.POWERLINE_INTERFERENCE.value,
    GuardFlag.BASELINE_WANDER.value,
    GuardFlag.LEAD_OFF_FLATLINE.value,
    GuardFlag.LEAD_OFF_SATURATION.value,
    GuardFlag.WINDOW_REPLAY.value,
    GuardFlag.OUT_OF_BOUNDS.value,
)

# (scenario, layer) -> (expected flags, "all" | "any")
EXPECTED_FLAGS: dict[tuple[str, str], tuple[tuple[str, ...], str]] = {
    ("powerline_interference", "signal"): ((GuardFlag.POWERLINE_INTERFERENCE.value,), "any"),
    ("baseline_wander", "signal"): ((GuardFlag.BASELINE_WANDER.value,), "any"),
    ("lead_off", "signal"): (
        (GuardFlag.LEAD_OFF_FLATLINE.value, GuardFlag.LEAD_OFF_SATURATION.value),
        "all",
    ),
    ("window_replay", "signal"): ((GuardFlag.WINDOW_REPLAY.value,), "any"),
    ("window_replay", "protocol"): ((GuardFlag.PROTOCOL_REPLAY_OR_DUP_SEQ.value,), "any"),
    ("csv_injection", "protocol"): (
        (GuardFlag.CSV_INJECTION.value, GuardFlag.MALFORMED_DELIMITER.value),
        "any",
    ),
    ("nan_inf", "protocol"): ((GuardFlag.NAN_INF_VALUE.value,), "any"),
    ("truncated_frame", "protocol"): ((GuardFlag.TRUNCATED_FRAME.value,), "any"),
    ("out_of_order_timestamp", "protocol"): ((GuardFlag.OUT_OF_ORDER_TIMESTAMP.value,), "any"),
    ("mac_spoof", "crypto/protocol"): (
        (GuardFlag.MAC_MISMATCH.value, GuardFlag.DOWNGRADE_UNAUTHENTICATED.value),
        "all",
    ),
    ("packet_drop_burst", "protocol"): ((GuardFlag.PACKET_DROP_GAP.value,), "any"),
}


def scenario_flags(scenario: str) -> tuple[str, ...]:
    """All flags that count as a correct detection for ``scenario`` (any layer)."""
    out: list[str] = []
    for (sc, _layer), (flags, _mode) in EXPECTED_FLAGS.items():
        if sc == scenario:
            out.extend(f for f in flags if f not in out)
    return tuple(out)


FLAG_TO_SCENARIO: dict[str, str] = {
    flag: sc for (sc, _layer), (flags, _mode) in EXPECTED_FLAGS.items() for flag in flags
}


@dataclass(slots=True)
class SpanScore:
    """Detection outcome for a single ground-truth fault span."""

    scenario: str
    layer: str
    start_sample: int
    end_sample: int
    wire_start: int
    wire_end: int
    detected: bool
    latency_samples: int | None
    latency_ms: float | None
    coverage: float | None
    containment: float | None
    flags_seen: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "scenario": self.scenario,
            "layer": self.layer,
            "start_sample": self.start_sample,
            "end_sample": self.end_sample,
            "wire_start": self.wire_start,
            "wire_end": self.wire_end,
            "detected": self.detected,
            "latency_samples": self.latency_samples,
            "latency_ms": None if self.latency_ms is None else round(self.latency_ms, 3),
            "coverage": None if self.coverage is None else round(self.coverage, 4),
            "containment": None if self.containment is None else round(self.containment, 4),
            "flags_seen": list(self.flags_seen),
        }


@dataclass(slots=True)
class DetectionEvaluation:
    """Per-span scores plus false-alarm statistics for one guarded stream."""

    spans: list[SpanScore]
    fs_hz: float
    clean_items: int
    clean_seconds: float
    clean_flagged_items: int
    clean_rejected_items: int
    collateral_rejected_items: int
    fp_episodes: dict[str, int] = field(default_factory=dict)
    clean_flag_items: dict[str, int] = field(default_factory=dict)

    def scenario_counts(self, scenarios: Iterable[str] | None = None) -> dict[str, dict[str, int]]:
        """TP/FN/FP per scenario (FP from that scenario's expected flags)."""
        names = list(scenarios) if scenarios is not None else sorted({s.scenario for s in self.spans})
        out: dict[str, dict[str, int]] = {}
        for sc in names:
            tp = sum(1 for s in self.spans if s.scenario == sc and s.detected)
            fn = sum(1 for s in self.spans if s.scenario == sc and not s.detected)
            fp = sum(self.fp_episodes.get(f, 0) for f in scenario_flags(sc))
            out[sc] = {"tp": tp, "fn": fn, "fp": fp}
        return out

    def to_dict(self) -> dict[str, object]:
        return {
            "spans": [s.to_dict() for s in self.spans],
            "clean_items": self.clean_items,
            "clean_seconds": round(self.clean_seconds, 3),
            "clean_flagged_items": self.clean_flagged_items,
            "clean_rejected_items": self.clean_rejected_items,
            "collateral_rejected_items": self.collateral_rejected_items,
            "fp_episodes": dict(sorted(self.fp_episodes.items())),
            "clean_flag_items": dict(sorted(self.clean_flag_items.items())),
        }


def _episodes(indices: Sequence[int], merge_gap: int) -> int:
    """Count runs in a sorted index list, merging gaps <= merge_gap."""
    count = 0
    prev: int | None = None
    for idx in indices:
        if prev is None or idx - prev > merge_gap:
            count += 1
        prev = idx
    return count


def evaluate_detection(
    spans: Sequence[FaultSpan],
    decisions: Sequence[GuardDecision],
    *,
    fs_hz: float,
    transport: str = "csv",
    samples_per_frame: int = 10,
    tolerance_s: float = 1.0,
    collateral_items: int = 3,
    episode_merge_s: float = 1.0,
) -> DetectionEvaluation:
    """Score StreamGuard ``decisions`` (aligned 1:1 with wire items) against ``spans``."""
    n_wire = len(decisions)
    spf = samples_per_frame if transport == "ble" else 1
    item_s = spf / fs_hz
    tol_items = int(round(tolerance_s / item_s))

    scores: list[SpanScore] = []
    excluded: set[int] = set()
    collateral: set[int] = set()

    for sp in spans:
        expected, mode = EXPECTED_FLAGS.get((sp.scenario, sp.layer), ((), "any"))
        ws, we = sp.wire_start, max(sp.wire_start, min(sp.wire_end, n_wire))
        if sp.layer == "signal":
            search_end = min(n_wire, we + tol_items)
        else:
            search_end = we
            if sp.scenario != "packet_drop_burst":
                collateral.update(range(we, min(n_wire, we + collateral_items)))
        excluded.update(range(ws, search_end))

        first_seen: dict[str, int] = {}
        seen_all: set[str] = set()
        for w in range(ws, search_end):
            for flag in decisions[w].flags:
                seen_all.add(flag)
                if flag in expected and flag not in first_seen:
                    first_seen[flag] = w
        # Latency = onset -> first expected flag; "all" mode only tightens the TP criterion.
        if mode == "all":
            detected = bool(expected) and all(f in first_seen for f in expected)
        else:
            detected = bool(first_seen)
        hit = min(first_seen.values()) if detected else None

        lat_samples = None if hit is None else max(0, (hit - ws) * spf)
        lat_ms = None if lat_samples is None else 1000.0 * lat_samples / fs_hz

        coverage = containment = None
        span_items = range(ws, we)
        if len(span_items):
            if sp.layer == "signal":
                coverage = sum(
                    1 for w in span_items if any(f in expected for f in decisions[w].flags)
                ) / len(span_items)
            elif sp.scenario != "packet_drop_burst":
                containment = sum(1 for w in span_items if not decisions[w].accepted) / len(span_items)

        scores.append(
            SpanScore(
                scenario=sp.scenario,
                layer=sp.layer,
                start_sample=sp.start_sample,
                end_sample=sp.end_sample,
                wire_start=ws,
                wire_end=we,
                detected=detected,
                latency_samples=lat_samples,
                latency_ms=lat_ms,
                coverage=coverage,
                containment=containment,
                flags_seen=tuple(sorted(seen_all)),
            )
        )

    collateral -= excluded
    flag_items: dict[str, list[int]] = {}
    clean_items = clean_flagged = clean_rejected = 0
    for w in range(n_wire):
        if w in excluded or w in collateral:
            continue
        clean_items += 1
        dec = decisions[w]
        if dec.flags:
            clean_flagged += 1
            for flag in dec.flags:
                flag_items.setdefault(flag, []).append(w)
        if not dec.accepted:
            clean_rejected += 1

    merge_gap = max(1, int(round(episode_merge_s / item_s)))
    return DetectionEvaluation(
        spans=scores,
        fs_hz=fs_hz,
        clean_items=clean_items,
        clean_seconds=clean_items * item_s,
        clean_flagged_items=clean_flagged,
        clean_rejected_items=clean_rejected,
        collateral_rejected_items=sum(1 for w in collateral if not decisions[w].accepted),
        fp_episodes={f: _episodes(v, merge_gap) for f, v in flag_items.items()},
        clean_flag_items={f: len(v) for f, v in flag_items.items()},
    )


def _pct(sorted_vals: Sequence[float], q: float) -> float | None:
    if not sorted_vals:
        return None
    pos = (q / 100.0) * (len(sorted_vals) - 1)
    lo = int(pos)
    hi = min(lo + 1, len(sorted_vals) - 1)
    return sorted_vals[lo] + (pos - lo) * (sorted_vals[hi] - sorted_vals[lo])


def _ratio(num: int, den: int) -> float | None:
    return round(num / den, 4) if den else None


def prf(tp: int, fp: int, fn: int) -> dict[str, float | None]:
    """Precision, recall and F1 (None when undefined)."""
    p = tp / (tp + fp) if (tp + fp) else None
    r = tp / (tp + fn) if (tp + fn) else None
    f1 = (2 * p * r / (p + r)) if (p is not None and r is not None and (p + r) > 0) else None
    return {
        "precision": None if p is None else round(p, 4),
        "recall": None if r is None else round(r, 4),
        "f1": None if f1 is None else round(f1, 4),
    }


def scenario_metrics(
    evals: Sequence[DetectionEvaluation],
    scenarios: Iterable[str] | None = None,
) -> dict[str, dict[str, object]]:
    """Pool spans across streams into per-scenario TP/FP/FN/P/R/F1/latency rows."""
    all_spans = [s for e in evals for s in e.spans]
    names = list(scenarios) if scenarios is not None else sorted({s.scenario for s in all_spans})
    fs_hz = evals[0].fs_hz if evals else 0.0
    rows: dict[str, dict[str, object]] = {}
    for sc in names:
        spans = [s for s in all_spans if s.scenario == sc]
        tp = sum(1 for s in spans if s.detected)
        fn = len(spans) - tp
        fp = sum(e.fp_episodes.get(f, 0) for e in evals for f in scenario_flags(sc))
        lat = sorted(s.latency_samples for s in spans if s.latency_samples is not None)
        covs = [s.coverage for s in spans if s.coverage is not None]
        cons = [s.containment for s in spans if s.containment is not None]

        def _lat(q: float) -> int | None:
            v = _pct(lat, q)
            return None if v is None else int(round(v))

        p50, p95 = _lat(50), _lat(95)
        rows[sc] = {
            "spans": len(spans),
            "tp": tp,
            "fp": fp,
            "fn": fn,
            **prf(tp, fp, fn),
            "latency_samples_p50": p50,
            "latency_samples_p95": p95,
            "latency_samples_max": lat[-1] if lat else None,
            "latency_ms_p50": None if p50 is None or not fs_hz else round(1000.0 * p50 / fs_hz, 2),
            "latency_ms_p95": None if p95 is None or not fs_hz else round(1000.0 * p95 / fs_hz, 2),
            "coverage_mean": round(sum(covs) / len(covs), 4) if covs else None,
            "containment_mean": round(sum(cons) / len(cons), 4) if cons else None,
        }
    return rows


def clean_region_summary(evals: Sequence[DetectionEvaluation]) -> dict[str, object]:
    """False-alarm statistics on wire items outside every fault span."""
    items = sum(e.clean_items for e in evals)
    seconds = sum(e.clean_seconds for e in evals)
    hours = seconds / 3600.0
    episodes: dict[str, int] = {}
    for e in evals:
        for f, c in e.fp_episodes.items():
            episodes[f] = episodes.get(f, 0) + c
    flagged = sum(e.clean_flagged_items for e in evals)
    rejected = sum(e.clean_rejected_items for e in evals)
    return {
        "items": items,
        "hours": round(hours, 4),
        "flagged_items": flagged,
        "rejected_items": rejected,
        "flagged_rate": _ratio(flagged, items),
        "rejected_rate": _ratio(rejected, items),
        "collateral_rejected_items": sum(e.collateral_rejected_items for e in evals),
        "fp_episodes": dict(sorted(episodes.items())),
        "fp_episodes_per_hour": {f: round(c / hours, 3) for f, c in sorted(episodes.items())}
        if hours
        else {},
    }


@dataclass(slots=True)
class MaskAgreement:
    """Per-sample agreement between guard flags and a ground-truth artifact mask."""

    noisy_samples: int
    clean_samples: int
    noisy_flagged: int
    clean_flagged: int
    segments: int
    segments_detected: int
    flag_noisy: dict[str, int] = field(default_factory=dict)
    flag_clean: dict[str, int] = field(default_factory=dict)

    @property
    def sensitivity(self) -> float | None:
        return self.noisy_flagged / self.noisy_samples if self.noisy_samples else None

    @property
    def false_flag_rate(self) -> float | None:
        return self.clean_flagged / self.clean_samples if self.clean_samples else None

    def to_dict(self) -> dict[str, object]:
        return {
            "noisy_samples": self.noisy_samples,
            "clean_samples": self.clean_samples,
            "noisy_flagged": self.noisy_flagged,
            "clean_flagged": self.clean_flagged,
            "sample_sensitivity": None if self.sensitivity is None else round(self.sensitivity, 4),
            "sample_false_flag_rate": None
            if self.false_flag_rate is None
            else round(self.false_flag_rate, 4),
            "segments": self.segments,
            "segments_detected": self.segments_detected,
            "flag_noisy": dict(sorted(self.flag_noisy.items())),
            "flag_clean": dict(sorted(self.flag_clean.items())),
        }


def mask_agreement(
    decisions: Sequence[GuardDecision],
    noisy_mask: Sequence[bool],
    flags: Sequence[str] = SIGNAL_FLAGS,
) -> MaskAgreement:
    """Compare per-sample CSV decisions with a ground-truth noisy-sample mask.

    Only ``flags`` count as an artifact alarm. A contiguous noisy segment is
    "detected" if any of its samples carries one of those flags.
    """
    if len(decisions) != len(noisy_mask):
        raise ValueError("decisions and noisy_mask must have equal length")
    watch = set(flags)
    out = MaskAgreement(0, 0, 0, 0, 0, 0)
    in_seg = False
    seg_hit = False
    for dec, noisy in zip(decisions, noisy_mask):
        hits = [f for f in dec.flags if f in watch]
        if noisy:
            if not in_seg:
                in_seg, seg_hit = True, False
                out.segments += 1
            out.noisy_samples += 1
            if hits:
                out.noisy_flagged += 1
                seg_hit = True
            for f in hits:
                out.flag_noisy[f] = out.flag_noisy.get(f, 0) + 1
        else:
            if in_seg:
                out.segments_detected += int(seg_hit)
                in_seg = False
            out.clean_samples += 1
            if hits:
                out.clean_flagged += 1
            for f in hits:
                out.flag_clean[f] = out.flag_clean.get(f, 0) + 1
    if in_seg:
        out.segments_detected += int(seg_hit)
    return out
