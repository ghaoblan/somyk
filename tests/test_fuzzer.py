"""Tests for deterministic two-layer chaos fuzzing."""
from __future__ import annotations

import pytest

from somyk.fuzzer import (
    ALL_SCENARIOS,
    PROTOCOL_SCENARIOS,
    SIGNAL_SCENARIOS,
    FuzzConfig,
    fuzz_stream,
    resolve_scenarios,
)
from somyk.protocol import Sample


def test_resolve_scenarios() -> None:
    assert resolve_scenarios("all") == ALL_SCENARIOS
    assert resolve_scenarios("protocol") == PROTOCOL_SCENARIOS
    assert resolve_scenarios("signal") == SIGNAL_SCENARIOS
    assert resolve_scenarios("lead_off, csv_injection, lead_off") == ("lead_off", "csv_injection")

    with pytest.raises(ValueError):
        resolve_scenarios("")
    with pytest.raises(ValueError):
        resolve_scenarios("does_not_exist")


@pytest.mark.parametrize("transport", ["csv", "ble"])
def test_fuzz_stream_is_seed_deterministic(mit_bih_data: tuple, transport: str) -> None:
    samples, fs_hz, _ = mit_bih_data
    r1 = fuzz_stream(samples, "all", FuzzConfig(seed=42, transport=transport), fs_hz=fs_hz)
    r2 = fuzz_stream(samples, "all", FuzzConfig(seed=42, transport=transport), fs_hz=fs_hz)
    assert r1.mutated_sha256 == r2.mutated_sha256
    assert r1.wire_items == r2.wire_items
    assert r1.events == r2.events


@pytest.mark.parametrize("transport", ["csv", "ble"])
@pytest.mark.parametrize("scenario", ALL_SCENARIOS)
def test_different_seeds_produce_distinct_mutations_per_scenario(
    mit_bih_data: tuple,
    transport: str,
    scenario: str,
) -> None:
    samples, fs_hz, _ = mit_bih_data
    r1 = fuzz_stream(samples, scenario, FuzzConfig(seed=42, transport=transport), fs_hz=fs_hz)
    r2 = fuzz_stream(samples, scenario, FuzzConfig(seed=99, transport=transport), fs_hz=fs_hz)
    assert r1.events, f"{scenario} emitted no injection events"
    assert r1.mutated_sha256 != r2.mutated_sha256


def test_fuzz_short_stream_and_error_guards(clean_synthetic_samples: list[Sample]) -> None:
    short = clean_synthetic_samples[:240]
    res_csv = fuzz_stream(short, "all", FuzzConfig(seed=7, transport="csv"), fs_hz=360.0)
    res_ble = fuzz_stream(short, "all", FuzzConfig(seed=7, transport="ble"), fs_hz=360.0)
    assert len(res_csv.events) >= len(ALL_SCENARIOS)
    assert len(res_ble.events) >= len(ALL_SCENARIOS)

    with pytest.raises(ValueError):
        fuzz_stream(short[:40], "all", FuzzConfig(seed=7, transport="csv"), fs_hz=360.0)
    with pytest.raises(ValueError):
        fuzz_stream(short, "all", FuzzConfig(seed=7, transport="udp"), fs_hz=360.0)
    with pytest.raises(ValueError):
        fuzz_stream(short, "mac_spoof", FuzzConfig(seed=7, transport="csv"), fs_hz=360.0)
    with pytest.raises(ValueError):
        fuzz_stream(short, "mac_spoof", FuzzConfig(seed=7, transport="ble"), fs_hz=360.0)


def test_mac_spoof_scenario_seed_determinism(mit_bih_data: tuple) -> None:
    samples, fs_hz, _ = mit_bih_data
    key = b"somyk-ble-hmac-secret"
    r1 = fuzz_stream(samples, "mac_spoof", FuzzConfig(seed=42, transport="ble", auth_key=key), fs_hz=fs_hz)
    r2 = fuzz_stream(samples, "mac_spoof", FuzzConfig(seed=42, transport="ble", auth_key=key), fs_hz=fs_hz)
    r3 = fuzz_stream(samples, "mac_spoof", FuzzConfig(seed=99, transport="ble", auth_key=key), fs_hz=fs_hz)
    assert r1.mutated_sha256 == r2.mutated_sha256
    assert r1.mutated_sha256 != r3.mutated_sha256
    assert any(ev.scenario == "mac_spoof" for ev in r1.events)
