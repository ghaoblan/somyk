"""Real-time streaming sanitizer, integrity verifier, and microsecond latency profiler."""
from __future__ import annotations

import bisect
import csv
import hashlib
import math
import re
import struct
import time
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Sequence

from somyk.protocol import ProtocolError, Sample, unpack_ble_frame

_STRICT_NUM_RE = re.compile(r"^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$")
_NON_FINITE_TOKENS = frozenset(
    {"nan", "+nan", "-nan", "inf", "+inf", "-inf", "infinity", "+infinity", "-infinity"}
)
_FORMULA_BYTE_MARKERS = (b"=", b"+", b"@", b"\t", b"\r")
_DDE_TOKENS = ("cmd|", "|'", "=hyperlink", "=exec", "=cmd", "+cmd", "-cmd", "@sum")


class GuardFlag(str, Enum):
    """Canonical fault and security detection flags emitted by StreamGuard."""

    CSV_INJECTION = "CSV_INJECTION"
    MALFORMED_DELIMITER = "MALFORMED_DELIMITER"
    TRUNCATED_FRAME = "TRUNCATED_FRAME"
    BAD_MAGIC = "BAD_MAGIC"
    UNSUPPORTED_VERSION = "UNSUPPORTED_VERSION"
    LENGTH_MISMATCH = "LENGTH_MISMATCH"
    CRC_MISMATCH = "CRC_MISMATCH"
    MAC_MISMATCH = "MAC_MISMATCH"
    DOWNGRADE_UNAUTHENTICATED = "DOWNGRADE_UNAUTHENTICATED"
    AUTH_KEY_REQUIRED = "AUTH_KEY_REQUIRED"
    NAN_INF_VALUE = "NAN_INF_VALUE"
    OUT_OF_BOUNDS = "OUT_OF_BOUNDS"
    OUT_OF_ORDER_TIMESTAMP = "OUT_OF_ORDER_TIMESTAMP"
    PROTOCOL_REPLAY_OR_DUP_SEQ = "PROTOCOL_REPLAY_OR_DUP_SEQ"
    PACKET_DROP_GAP = "PACKET_DROP_GAP"
    POWERLINE_INTERFERENCE = "POWERLINE_INTERFERENCE"
    BASELINE_WANDER = "BASELINE_WANDER"
    LEAD_OFF_FLATLINE = "LEAD_OFF_FLATLINE"
    LEAD_OFF_SATURATION = "LEAD_OFF_SATURATION"
    WINDOW_REPLAY = "WINDOW_REPLAY"


@dataclass(frozen=True, slots=True)
class GuardConfig:
    """Calibrated verification thresholds for physiological telemetry streams."""

    fs_hz: float = 360.0
    min_ecg_mV: float = -5.0
    max_ecg_mV: float = 5.0
    saturation_threshold_mV: float = 4.5
    saturation_min_samples: int = 5
    flatline_epsilon_mV: float = 1e-4
    flatline_min_samples: int = 36
    max_dt_factor: float = 2.5
    replay_window_size: int = 64
    replay_min_lag: int = 64
    replay_min_p2p_mV: float = 0.05
    replay_max_history: int = 4096
    powerline_freqs_hz: tuple[float, ...] = (50.0, 60.0)
    powerline_block_size: int = 180
    powerline_step: int = 45
    powerline_ratio_threshold: float = 0.05
    # Selected by benchmarks/run_physionet_benchmark.py --suites tune (100-series records):
    # an absolute amplitude gate removes v0.2's alarms on 7-16 uV mains residue in quiet
    # segments, which in turn allows a far lower energy-ratio threshold (higher recall).
    powerline_min_amplitude_mV: float = 0.04
    powerline_persistence: int = 1
    baseline_window_samples: int = 180
    baseline_wander_threshold_mV: float = 0.35
    max_abs_baseline_mV: float = 1.0
    auth_key: bytes | None = None
    # Baseline-wander detector. "median_velocity" (default since v0.3): two-stage running
    # median (QRS/PVC-robust baseline estimate) and a drift-velocity criterion
    # |b(t) - b(t - lag)| > threshold. "legacy_mean": v0.2 behaviour (0.5 s running mean
    # vs. the first window's mean, kept for comparison; high false-alarm rate on
    # arrhythmic records, see benchmarks/BENCHMARK_REPORT.md).
    baseline_mode: str = "median_velocity"
    baseline_median1_s: float = 0.200
    baseline_median2_s: float = 0.600
    baseline_lag_s: float = 1.0
    # Selected by benchmarks/run_physionet_benchmark.py --suites tune (records 108/203/208):
    # lowest false-alarm rate with >= 95 % recall on 0.7 mV injected drift.
    baseline_velocity_threshold_mV: float = 0.50

    @classmethod
    def for_fs(cls, fs_hz: float, auth_key: bytes | None = None, **overrides: object) -> "GuardConfig":
        """Create a GuardConfig with time-window parameters scaled to fs_hz.

        The window-replay memory is time-based (120 s of window digests) so replays of
        data older than ~11 s are still caught at typical ECG rates (v0.2 kept a fixed
        4096 digests regardless of ``fs_hz``).
        """
        params: dict[str, object] = dict(
            fs_hz=fs_hz,
            flatline_min_samples=max(20, int(round(0.10 * fs_hz))),
            powerline_block_size=max(64, int(round(0.50 * fs_hz))),
            powerline_step=max(16, int(round(0.125 * fs_hz))),
            baseline_window_samples=max(64, int(round(0.50 * fs_hz))),
            replay_max_history=max(4096, int(round(120.0 * fs_hz))),
            auth_key=auth_key,
        )
        params.update(overrides)
        return cls(**params)  # type: ignore[arg-type]


class _RunningMedian:
    """Exact sliding-window median using a sorted list (O(w) memmove, w ~ 10^2)."""

    __slots__ = ("_size", "_fifo", "_sorted")

    def __init__(self, size: int) -> None:
        self._size = max(1, size)
        self._fifo: deque[float] = deque()
        self._sorted: list[float] = []

    def clear(self) -> None:
        self._fifo.clear()
        self._sorted.clear()

    def push(self, v: float) -> float:
        self._fifo.append(v)
        bisect.insort(self._sorted, v)
        if len(self._fifo) > self._size:
            old = self._fifo.popleft()
            del self._sorted[bisect.bisect_left(self._sorted, old)]
        s = self._sorted
        n = len(s)
        mid = n // 2
        return s[mid] if n % 2 else 0.5 * (s[mid - 1] + s[mid])


class BaselineWanderTracker:
    """Streaming QRS-robust baseline estimate and drift velocity.

    Baseline ``b`` = running median (``median2_s``) of a running median (``median1_s``)
    of the raw signal - the classic two-stage median baseline estimator, which rejects
    QRS complexes (< 200 ms) and P/T waves. ``update`` returns the drift velocity
    ``|b(t) - b(t - lag_s)|`` in mV once ``lag_s`` of history exists, else ``None``.
    """

    def __init__(self, fs_hz: float, median1_s: float = 0.2, median2_s: float = 0.6, lag_s: float = 1.0) -> None:
        self._m1 = _RunningMedian(max(3, int(round(median1_s * fs_hz))) | 1)
        self._m2 = _RunningMedian(max(3, int(round(median2_s * fs_hz))) | 1)
        self._lag = max(1, int(round(lag_s * fs_hz)))
        self._hist: deque[float] = deque(maxlen=self._lag + 1)
        self._warmup = self._m1._size + self._m2._size
        self._count = 0
        self.baseline_mV: float | None = None

    def clear(self) -> None:
        self._m1.clear()
        self._m2.clear()
        self._hist.clear()
        self._count = 0
        self.baseline_mV = None

    def update(self, v: float) -> float | None:
        b = self._m2.push(self._m1.push(v))
        self._count += 1
        if self._count < self._warmup:
            return None
        self.baseline_mV = b
        self._hist.append(b)
        if len(self._hist) <= self._lag:
            return None
        return abs(b - self._hist[0])


@dataclass(slots=True)
class GuardDecision:
    """Per-frame or per-row verification decision."""

    frame_index: int
    seq: int | None
    time_s: float | None
    accepted: bool
    flags: tuple[str, ...]
    latency_us: float
    detail: str = ""
    samples: tuple[Sample, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "frame_index": self.frame_index,
            "seq": self.seq,
            "time_s": self.time_s,
            "accepted": self.accepted,
            "flags": list(self.flags),
            "latency_us": round(self.latency_us, 3),
            "detail": self.detail,
        }


@dataclass(slots=True)
class GuardMetrics:
    """Aggregate throughput, flagging, and microsecond latency statistics."""

    total_items: int
    accepted_items: int
    rejected_items: int
    flagged_items: int
    emitted_samples: int
    flag_counts: dict[str, int] = field(default_factory=dict)
    latency_us_min: float = 0.0
    latency_us_mean: float = 0.0
    latency_us_p50: float = 0.0
    latency_us_p95: float = 0.0
    latency_us_p99: float = 0.0
    latency_us_max: float = 0.0

    def to_dict(self) -> dict[str, object]:
        return {
            "total_items": self.total_items,
            "accepted_items": self.accepted_items,
            "rejected_items": self.rejected_items,
            "flagged_items": self.flagged_items,
            "emitted_samples": self.emitted_samples,
            "flag_counts": dict(self.flag_counts),
            "latency_us": {
                "min": round(self.latency_us_min, 3),
                "mean": round(self.latency_us_mean, 3),
                "p50": round(self.latency_us_p50, 3),
                "p95": round(self.latency_us_p95, 3),
                "p99": round(self.latency_us_p99, 3),
                "max": round(self.latency_us_max, 3),
            },
        }


def _percentile(sorted_vals: Sequence[float], q: float) -> float:
    """Compute linear-interpolated percentile (q in [0, 100]) on sorted values."""
    n = len(sorted_vals)
    if n == 0:
        return 0.0
    if n == 1:
        return float(sorted_vals[0])
    pos = (q / 100.0) * (n - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return float(sorted_vals[lo])
    frac = pos - lo
    return float(sorted_vals[lo] + frac * (sorted_vals[hi] - sorted_vals[lo]))


def _has_csv_injection_raw(raw_line: str) -> bool:
    """Detect spreadsheet formula/DDE payloads without flagging signed floats."""
    low = raw_line.lower()
    if any(tok in low for tok in _DDE_TOKENS):
        return True

    stripped_line = raw_line.lstrip(" ")
    if stripped_line.startswith(("=", "@", "\t", "\r")):
        return True

    for cell in raw_line.split(","):
        c = cell.strip()
        if not c:
            continue
        if len(c) >= 2 and ((c[0] == '"' and c[-1] == '"') or (c[0] == "'" and c[-1] == "'")):
            c = c[1:-1].strip()
        if not c:
            continue
        if c[0] in ("=", "@", "\t", "\r"):
            return True
        if c[0] in ("+", "-"):
            if c.lower() not in _NON_FINITE_TOKENS and not _STRICT_NUM_RE.match(c):
                return True
    return False


def _looks_like_formula_bytes(raw: bytes) -> bool:
    """Detect ASCII formula/DDE injection payloads inside malformed BLE frames."""
    trimmed = raw.lstrip(b" ")
    if trimmed.startswith(_FORMULA_BYTE_MARKERS):
        return True
    low = raw.lower()
    return b"cmd|" in low or b"|'" in low or b"=hyperlink" in low or b"=sum(" in low


def _parse_csv_fields(raw_line: str) -> tuple[list[str] | None, str | None]:
    """Parse a CSV row strictly; return (fields, failure_flag)."""
    if ";" in raw_line or "\t" in raw_line:
        return None, GuardFlag.MALFORMED_DELIMITER.value

    try:
        rows = list(csv.reader([raw_line], strict=True))
    except csv.Error:
        return None, GuardFlag.MALFORMED_DELIMITER.value

    if not rows:
        return None, GuardFlag.TRUNCATED_FRAME.value

    fields = rows[0]
    if len(fields) > 3:
        return None, GuardFlag.MALFORMED_DELIMITER.value
    if len(fields) < 3 or any(cell.strip() == "" for cell in fields):
        return None, GuardFlag.TRUNCATED_FRAME.value
    return fields, None


class PowerlineTracker:
    """Sliding-block Goertzel analysis of narrowband mains interference.

    Every ``step`` samples (once ``block_size`` samples are buffered) ``update`` returns,
    per configured frequency, ``(ratio, amplitude_mV)``: the fraction of the block's AC
    energy in that Goertzel bin (1.0 for a pure tone) and the estimated sinusoid
    amplitude ``2 * sqrt(|X|^2) / n``. Between evaluations it returns ``None``.
    Frequencies at or above Nyquist are ignored.
    """

    def __init__(
        self,
        fs_hz: float,
        freqs_hz: Sequence[float] = (50.0, 60.0),
        block_size: int = 180,
        step: int = 45,
    ) -> None:
        self._coeffs = tuple(
            2.0 * math.cos(2.0 * math.pi * f / fs_hz) for f in freqs_hz if 0.0 < f < fs_hz / 2.0
        )
        self._block = max(8, block_size)
        self._step = max(1, step)
        self._buf: deque[float] = deque(maxlen=self._block)
        self._since = 0

    @property
    def full(self) -> bool:
        return len(self._buf) == self._block

    def clear(self) -> None:
        self._buf.clear()
        self._since = 0

    def update(self, v: float) -> tuple[tuple[float, float], ...] | None:
        self._buf.append(v)
        self._since += 1
        if len(self._buf) < self._block or self._since < self._step:
            return None
        self._since = 0
        buf = self._buf
        n = len(buf)
        mean = sum(buf) / n
        ac = [x - mean for x in buf]
        ac_energy = sum(a * a for a in ac)
        out: list[tuple[float, float]] = []
        for coeff in self._coeffs:
            s1 = s2 = 0.0
            for a in ac:
                s0 = a + coeff * s1 - s2
                s2 = s1
                s1 = s0
            mag2 = max(0.0, s1 * s1 + s2 * s2 - coeff * s1 * s2)
            ratio = (2.0 * mag2 / n) / ac_energy if ac_energy >= 1e-9 else 0.0
            out.append((ratio, 2.0 * math.sqrt(mag2) / n))
        return tuple(out)


class StreamGuard:
    """Stateful real-time verifier for CSV rows and binary BLE ECG frames."""

    def __init__(self, config: GuardConfig | None = None) -> None:
        self.cfg = config or GuardConfig()
        self._frame_index = 0
        self._last_seq: int | None = None
        self._last_time_s: float | None = None
        self._last_frame_samples: int = 1
        self._ble_stride: int | None = None

        # Signal-layer continuity & detector state
        self._sample_counter = 0
        self._sat_run = 0
        self._flat_run = 0
        self._prev_sample_v: float | None = None

        self._replay_q: deque[int] = deque(maxlen=self.cfg.replay_window_size)
        self._replay_struct = struct.Struct(f"<{self.cfg.replay_window_size}h")
        self._replay_p2p_min_q = int(round(self.cfg.replay_min_p2p_mV * 1000.0))
        self._replay_seen: dict[bytes, int] = {}
        self._replay_fifo: deque[bytes] = deque()

        self._pl = PowerlineTracker(
            self.cfg.fs_hz,
            freqs_hz=self.cfg.powerline_freqs_hz,
            block_size=self.cfg.powerline_block_size,
            step=self.cfg.powerline_step,
        )
        self._pwr_hits = 0
        self._pwr_flagged = False

        self._baseline_q: deque[float] = deque(maxlen=self.cfg.baseline_window_samples)
        self._baseline_sum = 0.0
        self._baseline_ref: float | None = None
        if self.cfg.baseline_mode not in ("median_velocity", "legacy_mean"):
            raise ValueError(f"Unknown baseline_mode {self.cfg.baseline_mode!r}")
        self._bw = BaselineWanderTracker(
            self.cfg.fs_hz,
            median1_s=self.cfg.baseline_median1_s,
            median2_s=self.cfg.baseline_median2_s,
            lag_s=self.cfg.baseline_lag_s,
        )

        # Metrics & latency tracking
        self._accepted_items = 0
        self._rejected_items = 0
        self._flagged_items = 0
        self._emitted_samples = 0
        self._flag_counts: dict[str, int] = {}
        self._latencies_us: list[float] = []

    def _reset_continuity_buffers(self) -> None:
        """Reset short-term signal continuity buffers across packet drop gaps."""
        self._sat_run = 0
        self._flat_run = 0
        self._prev_sample_v = None
        self._replay_q.clear()
        self._pl.clear()
        self._pwr_hits = 0
        self._pwr_flagged = False
        self._baseline_q.clear()
        self._baseline_sum = 0.0
        self._bw.clear()

    def _inspect_sample(self, v: float) -> tuple[bool, list[str]]:
        """Evaluate bounds, lead-off, window replay, powerline hum, and baseline drift."""
        cfg = self.cfg
        flags: list[str] = []
        accepted = True

        # 1. Hard bounds check
        if v < cfg.min_ecg_mV or v > cfg.max_ecg_mV:
            flags.append(GuardFlag.OUT_OF_BOUNDS.value)
            return False, flags

        # 2. Lead-off rail saturation (pegged at +-5 mV rail or sustained >= threshold)
        if abs(v) >= cfg.saturation_threshold_mV:
            self._sat_run += 1
            if abs(v) >= cfg.max_ecg_mV - 1e-6 or self._sat_run >= cfg.saturation_min_samples:
                flags.append(GuardFlag.LEAD_OFF_SATURATION.value)
                accepted = False
        else:
            self._sat_run = 0

        is_saturated = GuardFlag.LEAD_OFF_SATURATION.value in flags

        # 3. Lead-off flatline check (skip during rail saturation so modes stay distinct)
        if is_saturated:
            self._flat_run = 0
            self._prev_sample_v = v
            is_flatline = False
        else:
            if self._prev_sample_v is not None and abs(v - self._prev_sample_v) <= cfg.flatline_epsilon_mV:
                self._flat_run += 1
            else:
                self._flat_run = 1
            self._prev_sample_v = v
            is_flatline = self._flat_run >= cfg.flatline_min_samples
            if is_flatline:
                flags.append(GuardFlag.LEAD_OFF_FLATLINE.value)
                accepted = False

        # Do not pollute replay/spectral/baseline buffers with dead or pegged electrode values.
        is_lead_off = is_flatline or is_saturated
        self._sample_counter += 1
        if is_lead_off:
            self._replay_q.clear()
            return accepted, flags

        # 4. Signal-layer window replay detection via quantized BLAKE2s window hashes
        q_val = max(-32768, min(32767, int(round(v * 1000.0))))
        self._replay_q.append(q_val)
        if len(self._replay_q) == cfg.replay_window_size:
            if (max(self._replay_q) - min(self._replay_q)) >= self._replay_p2p_min_q:
                packed = self._replay_struct.pack(*self._replay_q)
                digest = hashlib.blake2s(packed, digest_size=16).digest()
                first_seen = self._replay_seen.get(digest)
                if first_seen is not None:
                    if (self._sample_counter - first_seen) >= cfg.replay_min_lag:
                        flags.append(GuardFlag.WINDOW_REPLAY.value)
                        accepted = False
                else:
                    self._replay_seen[digest] = self._sample_counter
                    self._replay_fifo.append(digest)
                    if len(self._replay_fifo) > cfg.replay_max_history:
                        oldest = self._replay_fifo.popleft()
                        self._replay_seen.pop(oldest, None)

        # 5. Narrowband 50/60 Hz powerline interference via Goertzel (latched between steps)
        res = self._pl.update(v)
        if self._pl.full:
            if res is not None:
                hit = any(
                    ratio > cfg.powerline_ratio_threshold and amp >= cfg.powerline_min_amplitude_mV
                    for ratio, amp in res
                )
                self._pwr_hits = self._pwr_hits + 1 if hit else 0
                self._pwr_flagged = self._pwr_hits >= cfg.powerline_persistence
            if self._pwr_flagged:
                flags.append(GuardFlag.POWERLINE_INTERFERENCE.value)
        else:
            self._pwr_hits = 0
            self._pwr_flagged = False

        # 6. Sub-1 Hz baseline wander
        if cfg.baseline_mode == "median_velocity":
            vel = self._bw.update(v)
            if vel is not None and vel > cfg.baseline_velocity_threshold_mV:
                flags.append(GuardFlag.BASELINE_WANDER.value)
            return accepted, flags

        # legacy_mean: O(1) running mean vs first-window reference (v0.2 behaviour)
        if len(self._baseline_q) == cfg.baseline_window_samples:
            self._baseline_sum -= self._baseline_q[0]
        self._baseline_q.append(v)
        self._baseline_sum += v
        if len(self._baseline_q) == cfg.baseline_window_samples:
            mean = self._baseline_sum / cfg.baseline_window_samples
            if self._baseline_ref is None:
                self._baseline_ref = mean
            elif (
                abs(mean - self._baseline_ref) > cfg.baseline_wander_threshold_mV
                or abs(mean) > cfg.max_abs_baseline_mV
            ):
                flags.append(GuardFlag.BASELINE_WANDER.value)

        return accepted, flags

    def _record_decision(
        self,
        t0_ns: int,
        seq: int | None,
        time_s: float | None,
        accepted: bool,
        flags: Sequence[str],
        detail: str,
        samples: tuple[Sample, ...],
    ) -> GuardDecision:
        """Finalize metrics and build GuardDecision with microsecond latency."""
        latency_us = (time.perf_counter_ns() - t0_ns) / 1000.0
        unique_flags = tuple(dict.fromkeys(flags))

        frame_idx = self._frame_index
        self._frame_index += 1
        self._latencies_us.append(latency_us)

        if accepted:
            self._accepted_items += 1
            self._emitted_samples += len(samples)
        else:
            self._rejected_items += 1

        if unique_flags:
            self._flagged_items += 1
            for flag in unique_flags:
                self._flag_counts[flag] = self._flag_counts.get(flag, 0) + 1

        return GuardDecision(
            frame_index=frame_idx,
            seq=seq,
            time_s=time_s,
            accepted=accepted,
            flags=unique_flags,
            latency_us=latency_us,
            detail=detail,
            samples=samples if accepted else (),
        )

    def process_csv_line(self, raw_line: str) -> GuardDecision:
        """Validate and sanitize a single CSV telemetry row."""
        t0_ns = time.perf_counter_ns()

        if _has_csv_injection_raw(raw_line):
            return self._record_decision(
                t0_ns, None, None, False, (GuardFlag.CSV_INJECTION.value,),
                "formula or DDE payload rejected", (),
            )

        fields, parse_flag = _parse_csv_fields(raw_line)
        if parse_flag is not None or fields is None:
            flag = parse_flag or GuardFlag.MALFORMED_DELIMITER.value
            return self._record_decision(
                t0_ns, None, None, False, (flag,),
                f"CSV schema error: {flag}", (),
            )

        try:
            seq = int(fields[0].strip())
        except ValueError:
            return self._record_decision(
                t0_ns, None, None, False, (GuardFlag.MALFORMED_DELIMITER.value,),
                "non-integer sequence field", (),
            )

        try:
            time_s = float(fields[1].strip())
            ecg_mv = float(fields[2].strip())
        except ValueError:
            return self._record_decision(
                t0_ns, seq, None, False, (GuardFlag.MALFORMED_DELIMITER.value,),
                "non-numeric telemetry field", (),
            )

        if not (math.isfinite(time_s) and math.isfinite(ecg_mv)):
            return self._record_decision(
                t0_ns, seq, None, False, (GuardFlag.NAN_INF_VALUE.value,),
                "non-finite NaN or Inf value rejected", (),
            )

        if self._last_seq is not None and seq <= self._last_seq:
            return self._record_decision(
                t0_ns, seq, time_s, False, (GuardFlag.PROTOCOL_REPLAY_OR_DUP_SEQ.value,),
                f"duplicate or regressed seq={seq} (last={self._last_seq})", (),
            )

        if time_s < 0.0 or (self._last_time_s is not None and time_s <= self._last_time_s):
            return self._record_decision(
                t0_ns, seq, time_s, False, (GuardFlag.OUT_OF_ORDER_TIMESTAMP.value,),
                f"non-monotonic timestamp {time_s:.6f} (last={self._last_time_s})", (),
            )

        flags: list[str] = []
        expected_dt = 1.0 / self.cfg.fs_hz
        if self._last_seq is not None and self._last_time_s is not None:
            if seq > self._last_seq + 1 or (time_s - self._last_time_s) > self.cfg.max_dt_factor * expected_dt:
                flags.append(GuardFlag.PACKET_DROP_GAP.value)
                self._reset_continuity_buffers()

        self._last_seq = seq
        self._last_time_s = time_s

        accepted, sig_flags = self._inspect_sample(ecg_mv)
        flags.extend(sig_flags)
        sample = Sample(seq=seq, time_s=time_s, ecg_mV=ecg_mv)
        detail = ", ".join(dict.fromkeys(flags)) if flags else "ok"
        return self._record_decision(t0_ns, seq, time_s, accepted, flags, detail, (sample,))

    def process_ble_frame(self, raw: bytes) -> GuardDecision:
        """Validate and sanitize a single serialized BLE telemetry frame."""
        t0_ns = time.perf_counter_ns()

        try:
            frame = unpack_ble_frame(raw, auth_key=self.cfg.auth_key)
        except ProtocolError as exc:
            flags = [exc.code]
            if exc.code == GuardFlag.BAD_MAGIC.value and _looks_like_formula_bytes(raw):
                flags.append(GuardFlag.CSV_INJECTION.value)
            return self._record_decision(
                t0_ns, None, None, False, flags, str(exc), (),
            )

        if not math.isfinite(frame.time_s) or not all(math.isfinite(v) for v in frame.samples):
            return self._record_decision(
                t0_ns, frame.seq, None, False, (GuardFlag.NAN_INF_VALUE.value,),
                "non-finite float32 payload or timestamp in BLE frame", (),
            )

        if self._last_seq is not None and frame.seq <= self._last_seq:
            return self._record_decision(
                t0_ns, frame.seq, frame.time_s, False,
                (GuardFlag.PROTOCOL_REPLAY_OR_DUP_SEQ.value,),
                f"duplicate or regressed BLE seq={frame.seq} (last={self._last_seq})", (),
            )

        if frame.time_s < 0.0 or (self._last_time_s is not None and frame.time_s <= self._last_time_s):
            return self._record_decision(
                t0_ns, frame.seq, frame.time_s, False,
                (GuardFlag.OUT_OF_ORDER_TIMESTAMP.value,),
                f"non-monotonic BLE timestamp {frame.time_s:.6f} (last={self._last_time_s})", (),
            )

        flags: list[str] = []
        if self._ble_stride is None:
            self._ble_stride = len(frame.samples)

        if self._last_seq is not None and self._last_time_s is not None:
            expected_frame_dt = self._last_frame_samples / self.cfg.fs_hz
            if (
                frame.seq > self._last_seq + 1
                or (frame.time_s - self._last_time_s) > self.cfg.max_dt_factor * expected_frame_dt
            ):
                flags.append(GuardFlag.PACKET_DROP_GAP.value)
                self._reset_continuity_buffers()

        self._last_seq = frame.seq
        self._last_time_s = frame.time_s
        self._last_frame_samples = len(frame.samples)

        dt = 1.0 / self.cfg.fs_hz
        base_seq = frame.seq * (self._ble_stride or len(frame.samples))
        frame_accepted = True
        out_samples: list[Sample] = []

        for offset, val in enumerate(frame.samples):
            s_ok, s_flags = self._inspect_sample(val)
            if s_flags:
                flags.extend(s_flags)
            if not s_ok:
                frame_accepted = False
            out_samples.append(
                Sample(
                    seq=base_seq + offset,
                    time_s=frame.time_s + offset * dt,
                    ecg_mV=val,
                )
            )

        detail = ", ".join(dict.fromkeys(flags)) if flags else "ok"
        return self._record_decision(
            t0_ns, frame.seq, frame.time_s, frame_accepted, flags, detail, tuple(out_samples),
        )

    def process_stream(
        self,
        wire_items: Sequence[str] | Sequence[bytes],
        transport: str = "csv",
    ) -> tuple[list[GuardDecision], list[Sample], GuardMetrics]:
        """Process an entire stream of CSV lines or BLE frames sequentially."""
        if transport not in ("csv", "ble"):
            raise ValueError(f"Unsupported transport {transport!r}")

        decisions: list[GuardDecision] = []
        sanitized: list[Sample] = []
        if transport == "csv":
            for item in wire_items:
                dec = self.process_csv_line(str(item))
                decisions.append(dec)
                if dec.accepted:
                    sanitized.extend(dec.samples)
        else:
            for item in wire_items:
                dec = self.process_ble_frame(bytes(item))  # type: ignore[arg-type]
                decisions.append(dec)
                if dec.accepted:
                    sanitized.extend(dec.samples)

        return decisions, sanitized, self.get_metrics()

    def get_metrics(self) -> GuardMetrics:
        """Return aggregate counts and microsecond latency percentiles."""
        lats = sorted(self._latencies_us)
        if lats:
            lat_min = lats[0]
            lat_max = lats[-1]
            lat_mean = sum(lats) / len(lats)
            lat_p50 = _percentile(lats, 50.0)
            lat_p95 = _percentile(lats, 95.0)
            lat_p99 = _percentile(lats, 99.0)
        else:
            lat_min = lat_max = lat_mean = lat_p50 = lat_p95 = lat_p99 = 0.0

        return GuardMetrics(
            total_items=self._frame_index,
            accepted_items=self._accepted_items,
            rejected_items=self._rejected_items,
            flagged_items=self._flagged_items,
            emitted_samples=self._emitted_samples,
            flag_counts=dict(sorted(self._flag_counts.items())),
            latency_us_min=lat_min,
            latency_us_mean=lat_mean,
            latency_us_p50=lat_p50,
            latency_us_p95=lat_p95,
            latency_us_p99=lat_p99,
            latency_us_max=lat_max,
        )
