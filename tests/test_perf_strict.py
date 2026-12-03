"""Strict sub-millisecond per-item latency contract (opt-in).

Skipped by default because wall-clock percentiles are unreliable on shared or loaded
CPUs. Run on an idle machine with:

    SOMYK_STRICT_PERF=1 python -m pytest -m strict_perf -v
"""
from __future__ import annotations

import pytest

from latency_budget import LATENCY_STRICT_US, STRICT_PERF_ENABLED
from somyk.fuzzer import FuzzConfig, fuzz_stream
from somyk.guard import GuardConfig, StreamGuard
from somyk.protocol import samples_to_ble_frames, samples_to_csv_lines

pytestmark = [
    pytest.mark.strict_perf,
    pytest.mark.skipif(not STRICT_PERF_ENABLED, reason="set SOMYK_STRICT_PERF=1 to run strict latency checks"),
]


@pytest.mark.parametrize(
    ("transport", "auth_key"),
    [("csv", None), ("ble", None), ("ble", b"somyk-strict-perf-key")],
)
def test_fuzzed_stream_per_item_latency_under_1ms(mit_bih_data: tuple, transport: str, auth_key: bytes | None) -> None:
    samples, fs_hz, _ = mit_bih_data
    res = fuzz_stream(samples, "all", FuzzConfig(seed=42, transport=transport, auth_key=auth_key), fs_hz=fs_hz)
    _, _, metrics = StreamGuard(GuardConfig.for_fs(fs_hz, auth_key=auth_key)).process_stream(
        res.wire_items, transport=transport
    )
    assert metrics.latency_us_p50 < LATENCY_STRICT_US
    assert metrics.latency_us_p99 < LATENCY_STRICT_US


@pytest.mark.parametrize("transport", ["csv", "ble"])
def test_clean_stream_per_item_latency_under_1ms(mit_bih_data: tuple, transport: str) -> None:
    samples, fs_hz, _ = mit_bih_data
    wire = samples_to_csv_lines(samples) if transport == "csv" else samples_to_ble_frames(samples)
    _, _, metrics = StreamGuard(GuardConfig.for_fs(fs_hz)).process_stream(wire, transport=transport)
    assert metrics.latency_us_p50 < LATENCY_STRICT_US
    assert metrics.latency_us_p99 < LATENCY_STRICT_US
