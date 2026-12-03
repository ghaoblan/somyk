"""Deterministic two-layer fault and attack injector for physiological telemetry."""
from __future__ import annotations

import math
import random
import struct
import zlib
from dataclasses import dataclass, field, replace
from typing import Sequence

from somyk.protocol import (
    BLE_CRC_STRUCT,
    BLE_HEADER_STRUCT,
    BLEFrame,
    Sample,
    estimate_fs_hz,
    format_csv_row,
    pack_ble_frame,
    samples_to_ble_frames,
    samples_to_csv_lines,
    serialize_ble_stream,
    serialize_csv_stream,
    sha256_bytes,
    unpack_ble_frame,
)

PROTOCOL_SCENARIOS: tuple[str, ...] = (
    "csv_injection",
    "nan_inf",
    "truncated_frame",
    "out_of_order_timestamp",
    "packet_drop_burst",
)

SIGNAL_SCENARIOS: tuple[str, ...] = (
    "powerline_interference",
    "baseline_wander",
    "lead_off",
    "window_replay",
)

CRYPTO_SCENARIOS: tuple[str, ...] = ("mac_spoof",)

ALL_SCENARIOS: tuple[str, ...] = SIGNAL_SCENARIOS + PROTOCOL_SCENARIOS
KNOWN_SCENARIOS: tuple[str, ...] = ALL_SCENARIOS + CRYPTO_SCENARIOS


@dataclass(frozen=True, slots=True)
class InjectionEvent:
    """Ground-truth manifest record describing one injected fault or attack.

    Index spaces: ``layer == "signal"`` events index *clean samples* (``[start, end)``
    into the input sample list); all other events index the *final* fuzzed
    ``wire_items`` list (CSV rows or BLE frames). ``packet_drop_burst`` is an empty
    span (``start == end``) located at the first surviving item after the gap.
    """

    scenario: str
    layer: str
    start_index: int
    end_index: int
    count: int
    detail: str

    def to_dict(self) -> dict[str, object]:
        return {
            "scenario": self.scenario,
            "layer": self.layer,
            "start_index": self.start_index,
            "end_index": self.end_index,
            "count": self.count,
            "detail": self.detail,
        }


@dataclass(frozen=True, slots=True)
class FaultSpan:
    """Exact ground-truth interval of one injected fault/attack in *clean-sample* time.

    ``[start_sample, end_sample)`` indexes the clean input sample stream and
    ``[start_time_s, end_time_s)`` is the matching time interval. Protocol faults that
    *insert* wire items occupy no clean samples, so they are zero-length spans located
    at the insertion point; ``packet_drop_burst`` spans the dropped samples.
    ``[wire_start, wire_end)`` locates the same fault in the final fuzzed ``wire_items``
    (``wire_end == wire_start + 1`` for packet drops: the first post-gap item, where the
    gap becomes observable).
    """

    scenario: str
    start_sample: int
    end_sample: int
    start_time_s: float
    end_time_s: float
    layer: str = "signal"
    wire_start: int = 0
    wire_end: int = 0

    def to_dict(self) -> dict[str, object]:
        return {
            "scenario": self.scenario,
            "layer": self.layer,
            "start_sample": self.start_sample,
            "end_sample": self.end_sample,
            "start_time_s": round(self.start_time_s, 6),
            "end_time_s": round(self.end_time_s, 6),
            "wire_start": self.wire_start,
            "wire_end": self.wire_end,
        }


@dataclass(frozen=True, slots=True)
class FuzzConfig:
    """Configuration for deterministic chaos fuzzing."""

    seed: int = 42
    transport: str = "csv"
    powerline_hz: float = 60.0
    powerline_amp_mV: float = 0.45
    baseline_amp_mV: float = 0.90
    ble_samples_per_frame: int = 10
    auth_key: bytes | None = None


@dataclass(slots=True)
class FuzzResult:
    """Fuzzed wire payload plus deterministic digest and ground-truth manifest."""

    transport: str
    seed: int
    scenarios: tuple[str, ...]
    fs_hz: float
    wire_items: list[str] | list[bytes]
    mutated_sha256: str
    events: list[InjectionEvent]
    fault_spans: list[FaultSpan] = field(default_factory=list)
    samples_per_frame: int = 1


def wire_to_unit_map(n_wire: int, wire_events: Sequence[InjectionEvent]) -> list[int]:
    """Map each final wire index to its clean unit index (sample for CSV, frame for BLE).

    Injected items map to ``-1``; packet-drop gaps advance the unit counter by the
    number of dropped items. ``wire_events`` are the non-signal manifest events.
    """
    injected: set[int] = set()
    gaps: dict[int, int] = {}
    for ev in wire_events:
        if ev.layer == "signal":
            continue
        if ev.scenario == "packet_drop_burst":
            gaps[ev.start_index] = gaps.get(ev.start_index, 0) + ev.count
        else:
            injected.update(range(ev.start_index, ev.end_index))

    units: list[int] = []
    unit = 0
    for w in range(n_wire):
        unit += gaps.get(w, 0)
        if w in injected:
            units.append(-1)
        else:
            units.append(unit)
            unit += 1
    return units


def compute_fault_spans(
    events: Sequence[InjectionEvent],
    n_wire: int,
    transport: str,
    fs_hz: float,
    samples_per_frame: int = 10,
    t0_s: float = 0.0,
) -> list[FaultSpan]:
    """Translate a manifest into exact sample/time/wire ground-truth intervals."""
    spf = samples_per_frame if transport == "ble" else 1
    units = wire_to_unit_map(n_wire, events)

    def _t(sample: int) -> float:
        return t0_s + sample / fs_hz

    def _first_wire_at_or_after(unit: int) -> int:
        for w, u in enumerate(units):
            if u >= unit:
                return w
        return n_wire

    def _next_clean_unit(w: int) -> int:
        for j in range(w, n_wire):
            if units[j] >= 0:
                return units[j]
        last = max((u for u in units if u >= 0), default=-1)
        return last + 1

    spans: list[FaultSpan] = []
    for ev in events:
        if ev.layer == "signal":
            u0, u1 = ev.start_index // spf, -(-ev.end_index // spf)
            ws = _first_wire_at_or_after(u0)
            we = _first_wire_at_or_after(u1)
            spans.append(
                FaultSpan(ev.scenario, ev.start_index, ev.end_index, _t(ev.start_index),
                          _t(ev.end_index), ev.layer, ws, we)
            )
        elif ev.scenario == "packet_drop_burst":
            after = _next_clean_unit(ev.start_index) * spf
            before = after - ev.count * spf
            spans.append(
                FaultSpan(ev.scenario, before, after, _t(before), _t(after), ev.layer,
                          ev.start_index, min(n_wire, ev.start_index + 1))
            )
        else:
            at = _next_clean_unit(ev.end_index) * spf
            spans.append(
                FaultSpan(ev.scenario, at, at, _t(at), _t(at), ev.layer, ev.start_index, ev.end_index)
            )
    return spans


def resolve_scenarios(
    spec: str | Sequence[str],
    include_crypto: bool = False,
) -> tuple[str, ...]:
    """Expand scenario keywords ('all', 'protocol', 'signal', 'crypto') or lists."""
    if isinstance(spec, str):
        tokens = [tok.strip().lower() for tok in spec.split(",") if tok.strip()]
    else:
        tokens = [str(tok).strip().lower() for tok in spec if str(tok).strip()]

    if not tokens:
        raise ValueError("Scenario specification cannot be empty.")

    resolved: list[str] = []
    seen: set[str] = set()

    def _add(name: str) -> None:
        if name not in seen:
            seen.add(name)
            resolved.append(name)

    for token in tokens:
        if token == "all":
            for name in ALL_SCENARIOS:
                _add(name)
            if include_crypto:
                for name in CRYPTO_SCENARIOS:
                    _add(name)
        elif token == "protocol":
            for name in PROTOCOL_SCENARIOS:
                _add(name)
        elif token == "signal":
            for name in SIGNAL_SCENARIOS:
                _add(name)
        elif token == "crypto":
            for name in CRYPTO_SCENARIOS:
                _add(name)
        elif token in KNOWN_SCENARIOS:
            _add(token)
        else:
            valid = ", ".join((*KNOWN_SCENARIOS, "protocol", "signal", "crypto", "all"))
            raise ValueError(f"Unknown scenario {token!r}. Valid options: {valid}")

    return tuple(resolved)


def _select_donor_window(
    samples: Sequence[Sample],
    clean_prefix: int,
    win_len: int,
    rng: random.Random,
) -> tuple[int, list[float]]:
    """Select a normal-sinus donor window with clear QRS/waveform energy."""
    if win_len <= 0 or clean_prefix <= 0:
        return 0, []
    max_start = max(0, clean_prefix - win_len)
    candidates: list[tuple[int, float]] = []
    step = max(1, min(15, max_start // 6 or 1))
    for start in range(0, max_start + 1, step):
        seg = [s.ecg_mV for s in samples[start : start + win_len]]
        p2p = max(seg) - min(seg)
        candidates.append((start, p2p))

    strong = [c for c in candidates if c[1] >= 0.30]
    if strong:
        chosen_start, _ = rng.choice(strong)
    else:
        chosen_start, _ = max(candidates, key=lambda item: item[1])
    donor = [s.ecg_mV for s in samples[chosen_start : chosen_start + win_len]]
    return chosen_start, donor


def _slot_bounds(start: int, end: int, slot_idx: int, total_slots: int) -> tuple[int, int]:
    """Return [a, b) slice bounds partitioning [start, end) into total_slots parts."""
    span = end - start
    a = start + (span * slot_idx) // total_slots
    b = start + (span * (slot_idx + 1)) // total_slots
    return a, b


def _apply_signal_layer(
    samples: list[Sample],
    scenarios: tuple[str, ...],
    fs_hz: float,
    clean_prefix: int,
    signal_end: int,
    cfg: FuzzConfig,
    rng: random.Random,
) -> tuple[list[InjectionEvent], tuple[int, list[float]] | None]:
    """Apply physiological signal-layer corruptions to non-overlapping slots."""
    events: list[InjectionEvent] = []
    replay_donor_info: tuple[int, list[float]] | None = None

    for slot_idx, scenario in enumerate(SIGNAL_SCENARIOS):
        if scenario not in scenarios:
            continue
        slot_a, slot_b = _slot_bounds(clean_prefix, signal_end, slot_idx, len(SIGNAL_SCENARIOS))
        slot_len = slot_b - slot_a
        if slot_len < 16:
            raise ValueError(f"Input stream too short ({len(samples)} samples) for {scenario}")

        if scenario == "powerline_interference":
            win_len = min(max(int(round(fs_hz)), 180), max(16, slot_len - 20))
            start = slot_a + min(20, (slot_len - win_len) // 2)
            end = start + win_len
            phase = rng.uniform(0.0, 2.0 * math.pi)
            omega = 2.0 * math.pi * cfg.powerline_hz
            for i in range(start, end):
                s = samples[i]
                hum = cfg.powerline_amp_mV * math.sin(omega * s.time_s + phase)
                samples[i] = Sample(seq=s.seq, time_s=s.time_s, ecg_mV=s.ecg_mV + hum)
            events.append(
                InjectionEvent(
                    scenario=scenario,
                    layer="signal",
                    start_index=start,
                    end_index=end,
                    count=end - start,
                    detail=f"{cfg.powerline_hz:.1f} Hz sinusoid at {cfg.powerline_amp_mV:.2f} mV",
                )
            )

        elif scenario == "baseline_wander":
            win_len = min(max(int(round(1.2 * fs_hz)), 200), max(16, slot_len - 20))
            start = slot_a + min(20, (slot_len - win_len) // 2)
            end = start + win_len
            polarity = rng.choice((-1.0, 1.0))
            amp = cfg.baseline_amp_mV * rng.uniform(0.95, 1.15) * polarity
            denom = max(1, win_len - 1)
            for offset, idx in enumerate(range(start, end)):
                s = samples[idx]
                # Raised cosine drift starts/ends at 0 mV so adjacent slots stay clean.
                drift = amp * (0.5 - 0.5 * math.cos(2.0 * math.pi * offset / denom))
                samples[idx] = Sample(seq=s.seq, time_s=s.time_s, ecg_mV=s.ecg_mV + drift)
            events.append(
                InjectionEvent(
                    scenario=scenario,
                    layer="signal",
                    start_index=start,
                    end_index=end,
                    count=end - start,
                    detail=f"low-frequency raised-cosine baseline drift peak {amp:+.2f} mV",
                )
            )

        elif scenario == "lead_off":
            pad = min(15, max(2, slot_len // 12))
            gap = min(30, max(6, slot_len // 10))
            usable = slot_len - (2 * pad + gap)
            flat_len = max(40, min(150, usable // 2))
            sat_len = max(20, min(120, usable - flat_len))

            flat_start = slot_a + pad
            flat_end = flat_start + flat_len
            for i in range(flat_start, flat_end):
                s = samples[i]
                samples[i] = Sample(seq=s.seq, time_s=s.time_s, ecg_mV=0.0)

            sat_start = flat_end + gap
            sat_end = min(slot_b - pad, sat_start + sat_len)
            rail = rng.choice((-5.0, 5.0))
            for i in range(sat_start, sat_end):
                s = samples[i]
                samples[i] = Sample(seq=s.seq, time_s=s.time_s, ecg_mV=rail)

            events.append(
                InjectionEvent(
                    scenario=scenario,
                    layer="signal",
                    start_index=flat_start,
                    end_index=sat_end,
                    count=(flat_end - flat_start) + (sat_end - sat_start),
                    detail=(
                        f"flatline 0.0 mV [{flat_start}:{flat_end}) + "
                        f"rail saturation {rail:+.1f} mV [{sat_start}:{sat_end})"
                    ),
                )
            )

        elif scenario == "window_replay":
            win_len = min(max(96, int(round(0.5 * fs_hz))), clean_prefix, slot_len - 20)
            start = slot_a + min(15, max(0, (slot_len - win_len) // 2))
            end = start + win_len
            donor_start, donor = _select_donor_window(samples, clean_prefix, win_len, rng)
            for offset, idx in enumerate(range(start, end)):
                s = samples[idx]
                samples[idx] = Sample(seq=s.seq, time_s=s.time_s, ecg_mV=donor[offset])
            replay_donor_info = (donor_start, donor)
            events.append(
                InjectionEvent(
                    scenario=scenario,
                    layer="signal",
                    start_index=start,
                    end_index=end,
                    count=win_len,
                    detail=(
                        f"copied normal-sinus donor [{donor_start}:{donor_start + win_len}) "
                        f"over [{start}:{end}) with fresh seq/time_s"
                    ),
                )
            )

    return events, replay_donor_info


def _sample_idx_to_wire_idx(sample_idx: int, transport: str, spf: int, n_wire: int) -> int:
    """Map a sample index into a valid non-header wire index."""
    raw_idx = sample_idx if transport == "csv" else (sample_idx // spf)
    return max(2, min(n_wire - 2, raw_idx))


def _csv_wire_seq_time(row: str, fallback_seq: int, fallback_t: float) -> tuple[int, float]:
    """Extract (seq, time_s) from a canonical CSV row."""
    parts = row.split(",")
    if len(parts) >= 2:
        try:
            return int(parts[0]), float(parts[1])
        except ValueError:
            pass
    return fallback_seq, fallback_t


def _apply_protocol_layer(
    wire_items: list[str] | list[bytes],
    samples: Sequence[Sample],
    scenarios: tuple[str, ...],
    proto_start_sample: int,
    cfg: FuzzConfig,
    rng: random.Random,
    replay_donor_sample_idx: int | None,
) -> list[InjectionEvent]:
    """Apply protocol/parser mutations in descending wire index order to avoid index shift."""
    transport = cfg.transport
    spf = cfg.ble_samples_per_frame
    n_samples = len(samples)
    n_wire = len(wire_items)

    actions: list[tuple[int, str]] = []
    if "window_replay" in scenarios and replay_donor_sample_idx is not None:
        # Insert 1 protocol duplicate-seq item right after the signal replay slot.
        proto_replay_sample = min(proto_start_sample - 10, max(clean_idx := 20, proto_start_sample - 20))
        if proto_replay_sample > clean_idx:
            actions.append((_sample_idx_to_wire_idx(proto_replay_sample, transport, spf, n_wire), "dup_seq"))

    proto_order = (
        "csv_injection",
        "nan_inf",
        "truncated_frame",
        "out_of_order_timestamp",
        "mac_spoof",
        "packet_drop_burst",
    )
    for slot_idx, scenario in enumerate(proto_order):
        if scenario not in scenarios:
            continue
        slot_a, slot_b = _slot_bounds(proto_start_sample, n_samples - 10, slot_idx, len(proto_order))
        anchor_sample = (slot_a + slot_b) // 2
        wire_idx = _sample_idx_to_wire_idx(anchor_sample, transport, spf, n_wire)
        actions.append((wire_idx, scenario))

    # Deduplicate/separate colliding wire indices on very short streams before sorting descending.
    actions.sort(key=lambda pair: pair[0])
    spaced: list[tuple[int, str]] = []
    prev_w = -1
    for w_idx, name in actions:
        adj = max(w_idx, prev_w + 1)
        adj = min(adj, n_wire - 2)
        spaced.append((adj, name))
        prev_w = adj

    events: list[InjectionEvent] = []
    # (anchor wire index, net item-count delta) per applied action, used afterwards to
    # translate each event's indices into final post-mutation wire coordinates.
    applied: list[tuple[int, int]] = []
    # Apply from highest wire index down to lowest so lower indices stay invariant.
    for wire_idx, action in reversed(spaced):
        n_before = len(wire_items)
        n_events_before = len(events)
        if action == "dup_seq":
            donor_wire = max(1, min(wire_idx - 2, (replay_donor_sample_idx or 0) if transport == "csv" else ((replay_donor_sample_idx or 0) // spf)))
            dup_item = wire_items[donor_wire]
            wire_items.insert(wire_idx, dup_item)  # type: ignore[arg-type]
            events.append(
                InjectionEvent(
                    scenario="window_replay",
                    layer="protocol",
                    start_index=wire_idx,
                    end_index=wire_idx + 1,
                    count=1,
                    detail=f"verbatim duplicate-seq replay of wire[{donor_wire}] at wire[{wire_idx}]",
                )
            )

        elif action == "csv_injection":
            if transport == "csv":
                dummy_seq = rng.randint(9000, 9999)
                payloads = [
                    "=cmd|' /C calc'!A0",
                    f"+cmd|' /C powershell'!A0,0.000000,0.00000",
                    "-2+3+cmd|' /C calc'!A0",
                    "@SUM(1+1)*cmd|' /C calc'!A0",
                    f"{dummy_seq};1.000000;0.12000",
                    f"{dummy_seq},1.000000,0.12000,EXTRA_COL",
                ]
                rng.shuffle(payloads)
                for offset, row in enumerate(payloads):
                    wire_items.insert(wire_idx + offset, row)  # type: ignore[arg-type]
                events.append(
                    InjectionEvent(
                        scenario=action,
                        layer="protocol",
                        start_index=wire_idx,
                        end_index=wire_idx + len(payloads),
                        count=len(payloads),
                        detail="OWASP formula/DDE payloads and malformed delimiters",
                    )
                )
            else:
                tag = rng.randint(10, 99)
                payloads_b = [
                    f"=cmd|' /C calc'!A{tag}".encode("ascii"),
                    f"+cmd|' /C powershell'!B{tag}".encode("ascii"),
                    f"@SUM(1+1)*cmd|' /C calc'!C{tag}".encode("ascii"),
                ]
                for offset, frame_b in enumerate(payloads_b):
                    wire_items.insert(wire_idx + offset, frame_b)  # type: ignore[arg-type]
                events.append(
                    InjectionEvent(
                        scenario=action,
                        layer="protocol",
                        start_index=wire_idx,
                        end_index=wire_idx + len(payloads_b),
                        count=len(payloads_b),
                        detail="ASCII formula/DDE injection payloads in BLE stream",
                    )
                )

        elif action == "nan_inf":
            if transport == "csv":
                curr_seq, curr_t = _csv_wire_seq_time(str(wire_items[wire_idx]), wire_idx, 0.0)
                prev_t = curr_t - 0.001
                vals = ["nan", "inf", "-inf"]
                rng.shuffle(vals)
                bad_rows = [
                    f"{curr_seq},{prev_t + 0.0002:.6f},{vals[0]}",
                    f"{curr_seq},{prev_t + 0.0004:.6f},{vals[1]}",
                    f"{curr_seq},{prev_t + 0.0006:.6f},{vals[2]}",
                    f"{curr_seq},nan,0.10000",
                ]
                for offset, row in enumerate(bad_rows):
                    wire_items.insert(wire_idx + offset, row)  # type: ignore[arg-type]
                events.append(
                    InjectionEvent(
                        scenario=action,
                        layer="protocol",
                        start_index=wire_idx,
                        end_index=wire_idx + len(bad_rows),
                        count=len(bad_rows),
                        detail="NaN, +Inf, and -Inf injected into CSV ecg_mV and time_s",
                    )
                )
            else:
                ref_frame = unpack_ble_frame(bytes(wire_items[wire_idx]), auth_key=cfg.auth_key)
                bad_pos = rng.randrange(0, len(ref_frame.samples))
                bad_frames: list[bytes] = []
                for idx_offset, bad_val in enumerate((float("nan"), float("inf"), float("-inf"))):
                    mutated = list(ref_frame.samples)
                    mutated[bad_pos] = bad_val
                    bad_frames.append(
                        pack_ble_frame(
                            BLEFrame(
                                seq=ref_frame.seq,
                                time_s=ref_frame.time_s - 0.0005 + (idx_offset * 0.0001),
                                samples=tuple(mutated),
                                version=ref_frame.version,
                            ),
                            auth_key=cfg.auth_key,
                        )
                    )
                for offset, fb in enumerate(bad_frames):
                    wire_items.insert(wire_idx + offset, fb)  # type: ignore[arg-type]
                events.append(
                    InjectionEvent(
                        scenario=action,
                        layer="protocol",
                        start_index=wire_idx,
                        end_index=wire_idx + len(bad_frames),
                        count=len(bad_frames),
                        detail="IEEE-754 NaN/+Inf/-Inf BLE frames packed with valid CRC-32",
                    )
                )

        elif action == "truncated_frame":
            if transport == "csv":
                curr_seq, curr_t = _csv_wire_seq_time(str(wire_items[wire_idx]), wire_idx, 0.0)
                cut_rows = [
                    f"{curr_seq},{curr_t:.6f},",
                    f"{curr_seq},{curr_t:.6f}",
                    f"{curr_seq}",
                ]
                rng.shuffle(cut_rows)
                for offset, row in enumerate(cut_rows):
                    wire_items.insert(wire_idx + offset, row)  # type: ignore[arg-type]
                events.append(
                    InjectionEvent(
                        scenario=action,
                        layer="protocol",
                        start_index=wire_idx,
                        end_index=wire_idx + len(cut_rows),
                        count=len(cut_rows),
                        detail="truncated CSV rows (empty field, missing field, seq-only)",
                    )
                )
            else:
                valid_raw = bytes(wire_items[wire_idx])
                hdr_cut = rng.randint(6, 15)
                pay_cut = rng.randint(21, max(22, len(valid_raw) - 6))
                crc_cut = len(valid_raw) - rng.randint(1, 3)
                cuts = [valid_raw[:hdr_cut], valid_raw[:pay_cut], valid_raw[:crc_cut]]
                for offset, fb in enumerate(cuts):
                    wire_items.insert(wire_idx + offset, fb)  # type: ignore[arg-type]
                events.append(
                    InjectionEvent(
                        scenario=action,
                        layer="protocol",
                        start_index=wire_idx,
                        end_index=wire_idx + len(cuts),
                        count=len(cuts),
                        detail=f"truncated BLE frames at bytes ({hdr_cut}, {pay_cut}, {crc_cut})",
                    )
                )

        elif action == "out_of_order_timestamp":
            delta = round(rng.uniform(0.15, 0.65), 6)
            if transport == "csv":
                curr_seq, curr_t = _csv_wire_seq_time(str(wire_items[wire_idx]), wire_idx, 1.0)
                _, prev_t = _csv_wire_seq_time(str(wire_items[wire_idx - 1]), wire_idx - 1, curr_t)
                rewound = [
                    f"{curr_seq},{prev_t - delta:.6f},0.05000",
                    f"{curr_seq},{prev_t:.6f},0.04500",
                ]
                for offset, row in enumerate(rewound):
                    wire_items.insert(wire_idx + offset, row)  # type: ignore[arg-type]
                events.append(
                    InjectionEvent(
                        scenario=action,
                        layer="protocol",
                        start_index=wire_idx,
                        end_index=wire_idx + len(rewound),
                        count=len(rewound),
                        detail=f"timestamp rewound by -{delta:.3f} s and equal-timestamp copy",
                    )
                )
            else:
                curr_frame = unpack_ble_frame(bytes(wire_items[wire_idx]), auth_key=cfg.auth_key)
                prev_frame = unpack_ble_frame(bytes(wire_items[wire_idx - 1]), auth_key=cfg.auth_key)
                spoofed = [
                    pack_ble_frame(
                        BLEFrame(
                            seq=curr_frame.seq,
                            time_s=prev_frame.time_s - delta,
                            samples=curr_frame.samples,
                            version=curr_frame.version,
                        ),
                        auth_key=cfg.auth_key,
                    ),
                    pack_ble_frame(
                        BLEFrame(
                            seq=curr_frame.seq,
                            time_s=prev_frame.time_s,
                            samples=curr_frame.samples,
                            version=curr_frame.version,
                        ),
                        auth_key=cfg.auth_key,
                    ),
                ]
                for offset, fb in enumerate(spoofed):
                    wire_items.insert(wire_idx + offset, fb)  # type: ignore[arg-type]
                events.append(
                    InjectionEvent(
                        scenario=action,
                        layer="protocol",
                        start_index=wire_idx,
                        end_index=wire_idx + len(spoofed),
                        count=len(spoofed),
                        detail=f"BLE timestamps rewound by -{delta:.3f} s with valid CRC-32",
                    )
                )

        elif action == "mac_spoof":
            valid_raw = bytearray(bytes(wire_items[wire_idx]))
            ref_frame = unpack_ble_frame(bytes(valid_raw), auth_key=cfg.auth_key)
            tampered_val = ref_frame.samples[0] + rng.choice((-2.5, 2.5))
            struct.pack_into("<f", valid_raw, BLE_HEADER_STRUCT.size, tampered_val)
            crc_off = len(valid_raw) - BLE_CRC_STRUCT.size
            re_crc = zlib.crc32(memoryview(valid_raw)[:crc_off]) & 0xFFFFFFFF
            BLE_CRC_STRUCT.pack_into(valid_raw, crc_off, re_crc)

            downgrade = pack_ble_frame(
                BLEFrame(
                    seq=ref_frame.seq,
                    time_s=ref_frame.time_s - 0.0002,
                    samples=ref_frame.samples,
                    version=1,
                ),
                auth_key=None,
            )
            forged_frames = [bytes(valid_raw), downgrade]
            for offset, fb in enumerate(forged_frames):
                wire_items.insert(wire_idx + offset, fb)  # type: ignore[arg-type]
            events.append(
                InjectionEvent(
                    scenario=action,
                    layer="crypto/protocol",
                    start_index=wire_idx,
                    end_index=wire_idx + len(forged_frames),
                    count=len(forged_frames),
                    detail="forged BLE v2 payload (invalid HMAC, valid CRC-32) + v1 downgrade frame",
                )
            )

        elif action == "packet_drop_burst":
            desired = 20 if transport == "csv" else 3
            max_drop = max(1, len(wire_items) - wire_idx - 2)
            drop_count = min(desired, max_drop)
            jitter_max = max(0, max_drop - drop_count)
            drop_start = wire_idx + (rng.randint(0, min(5, jitter_max)) if jitter_max > 0 else 0)
            drop_end = drop_start + drop_count
            del wire_items[drop_start:drop_end]
            # After deletion the gap sits *before* wire[drop_start]; record it as an
            # empty span so the manifest points at the first surviving post-gap item.
            events.append(
                InjectionEvent(
                    scenario=action,
                    layer="protocol",
                    start_index=drop_start,
                    end_index=drop_start,
                    count=drop_count,
                    detail=(
                        f"dropped {drop_count} consecutive {transport.upper()} items "
                        f"immediately before wire[{drop_start}]"
                    ),
                )
            )

        if len(events) > n_events_before:
            applied.append((wire_idx, len(wire_items) - n_before))

    # Each event was recorded before lower-index actions were applied, so shift it by
    # the net number of items inserted/deleted at strictly lower anchor indices.
    if events:
        anchors = [anchor for anchor, _ in applied]
        shifted: list[InjectionEvent] = []
        for ev, anchor in zip(events, anchors):
            shift = sum(delta for other, delta in applied if other < anchor)
            shifted.append(
                replace(ev, start_index=ev.start_index + shift, end_index=ev.end_index + shift)
            )
        events = shifted

    events.reverse()
    return events


def fuzz_stream(
    samples: Sequence[Sample],
    scenarios: str | Sequence[str] = "all",
    config: FuzzConfig | None = None,
    fs_hz: float | None = None,
) -> FuzzResult:
    """Apply deterministic chaos mutations across signal and/or protocol layers."""
    cfg = config or FuzzConfig()
    if cfg.transport not in ("csv", "ble"):
        raise ValueError(f"Unsupported transport {cfg.transport!r}; expected 'csv' or 'ble'")

    include_crypto = cfg.transport == "ble" and cfg.auth_key is not None
    resolved = resolve_scenarios(scenarios, include_crypto=include_crypto)
    if "mac_spoof" in resolved and (cfg.transport != "ble" or cfg.auth_key is None):
        raise ValueError("Scenario 'mac_spoof' requires transport='ble' and auth_key.")
    effective_fs = fs_hz if fs_hz is not None else estimate_fs_hz(samples)
    rng = random.Random(cfg.seed)

    working = list(samples)
    n = len(working)
    if n < 80:
        raise ValueError(f"Need at least 80 samples for chaos fuzzing, got {n}")

    clean_prefix = min(360, max(24, n // 8))
    mutable_span = n - clean_prefix
    signal_end = clean_prefix + int(0.70 * mutable_span)

    signal_events, replay_info = _apply_signal_layer(
        samples=working,
        scenarios=resolved,
        fs_hz=effective_fs,
        clean_prefix=clean_prefix,
        signal_end=signal_end,
        cfg=cfg,
        rng=rng,
    )

    if cfg.transport == "csv":
        wire_items: list[str] | list[bytes] = samples_to_csv_lines(working)
    else:
        wire_items = samples_to_ble_frames(
            working,
            samples_per_frame=cfg.ble_samples_per_frame,
            auth_key=cfg.auth_key,
        )

    proto_events = _apply_protocol_layer(
        wire_items=wire_items,
        samples=working,
        scenarios=resolved,
        proto_start_sample=signal_end,
        cfg=cfg,
        rng=rng,
        replay_donor_sample_idx=replay_info[0] if replay_info else None,
    )

    if cfg.transport == "csv":
        serialized = serialize_csv_stream(wire_items)  # type: ignore[arg-type]
    else:
        serialized = serialize_ble_stream(wire_items)  # type: ignore[arg-type]

    events = [*signal_events, *proto_events]
    spf = cfg.ble_samples_per_frame if cfg.transport == "ble" else 1
    return FuzzResult(
        transport=cfg.transport,
        seed=cfg.seed,
        scenarios=resolved,
        fs_hz=effective_fs,
        wire_items=wire_items,
        mutated_sha256=sha256_bytes(serialized),
        events=events,
        fault_spans=compute_fault_spans(
            events,
            n_wire=len(wire_items),
            transport=cfg.transport,
            fs_hz=effective_fs,
            samples_per_frame=spf,
            t0_s=samples[0].time_s,
        ),
        samples_per_frame=spf,
    )
