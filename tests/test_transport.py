"""Tests for live UDP streaming and loopback verification."""
from __future__ import annotations

import pytest

from latency_budget import assert_latency_sane

from somyk.audit import SCENARIO_SPEC
from somyk.fuzzer import FuzzConfig, fuzz_stream
from somyk.guard import GuardConfig, StreamGuard
from somyk.transport import run_udp_loopback


@pytest.mark.parametrize(
    ("transport", "auth_key"),
    [
        ("ble", None),
        ("ble", b"somyk-udp-hmac-key"),
        ("csv", None),
    ],
)
def test_live_udp_loopback_detects_all_scenarios(
    mit_bih_data: tuple,
    transport: str,
    auth_key: bytes | None,
) -> None:
    samples, fs_hz, _ = mit_bih_data
    res = fuzz_stream(
        samples,
        "all",
        FuzzConfig(seed=42, transport=transport, auth_key=auth_key),
        fs_hz=fs_hz,
    )
    guard = StreamGuard(GuardConfig.for_fs(fs_hz, auth_key=auth_key))
    decisions, sanitized, metrics = run_udp_loopback(
        res.wire_items,
        guard=guard,
        transport=transport,
        interval_ms=0.0,
        timeout_s=5.0,
    )

    assert len(decisions) == len(res.wire_items)
    assert metrics.total_items == len(res.wire_items)
    assert len(sanitized) == metrics.emitted_samples
    assert_latency_sane(metrics)

    for sc in res.scenarios:
        _, req_flags, _ = SCENARIO_SPEC[sc]
        for flag in req_flags:
            assert metrics.flag_counts.get(flag, 0) > 0, f"UDP missed {flag} for {sc}"
