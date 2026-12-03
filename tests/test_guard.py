"""Tests for real-time StreamGuard detection, false-positive freedom, and latency."""
from __future__ import annotations

import math

import pytest

from somyk.fuzzer import FuzzConfig, fuzz_stream
from somyk.guard import GuardConfig, GuardFlag, StreamGuard
from somyk.protocol import (
    BLEFrame,
    Sample,
    pack_ble_frame,
    samples_to_ble_frames,
    samples_to_csv_lines,
)


@pytest.mark.parametrize("transport", ["csv", "ble"])
def test_clean_real_mit_bih_zero_false_positives_and_subms_latency(
    mit_bih_data: tuple,
    transport: str,
) -> None:
    samples, fs_hz, _ = mit_bih_data
    wire = samples_to_csv_lines(samples) if transport == "csv" else samples_to_ble_frames(samples)
    guard = StreamGuard(GuardConfig(fs_hz=fs_hz))
    decisions, sanitized, metrics = guard.process_stream(wire, transport=transport)

    assert len(decisions) == len(wire)
    assert metrics.accepted_items == len(wire)
    assert metrics.rejected_items == 0
    assert metrics.flagged_items == 0
    assert metrics.flag_counts == {}
    assert len(sanitized) == len(samples)
    assert metrics.latency_us_p50 < 1000.0
    assert metrics.latency_us_p99 < 1000.0


@pytest.mark.parametrize("transport", ["csv", "ble"])
def test_clean_synthetic_stream_zero_false_positives(
    clean_synthetic_samples: list[Sample],
    transport: str,
) -> None:
    wire = (
        samples_to_csv_lines(clean_synthetic_samples)
        if transport == "csv"
        else samples_to_ble_frames(clean_synthetic_samples)
    )
    guard = StreamGuard(GuardConfig(fs_hz=360.0))
    _, sanitized, metrics = guard.process_stream(wire, transport=transport)
    assert metrics.rejected_items == 0
    assert metrics.flag_counts == {}
    assert len(sanitized) == len(clean_synthetic_samples)


def test_csv_injection_vs_signed_floats() -> None:
    guard = StreamGuard(GuardConfig(fs_hz=360.0))

    # Legitimate negative/positive and scientific notation floats must pass.
    valid_rows = [
        "0,0.000000,-0.14500",
        "1,0.002778,+0.14500",
        "2,0.005556,-1.25e-1",
    ]
    for row in valid_rows:
        dec = guard.process_csv_line(row)
        assert dec.accepted is True
        assert dec.flags == ()

    malicious_rows = [
        "=cmd|' /C calc'!A0",
        "+cmd|' /C powershell'!A0,0.010000,0.10000",
        "-2+3+cmd|' /C calc'!A0",
        "@SUM(1+1)*cmd|' /C calc'!A0",
        "\t=cmd|' /C calc'!A0",
        '3,0.008333,"=HYPERLINK(""http://evil.invalid"",""click"")"',
    ]
    for row in malicious_rows:
        dec = guard.process_csv_line(row)
        assert dec.accepted is False
        assert GuardFlag.CSV_INJECTION.value in dec.flags

    malformed_rows = [
        "4;0.011111;0.10000",
        "4,0.011111,0.10000,EXTRA",
        '4,0.011111,"unclosed',
    ]
    for row in malformed_rows:
        dec = guard.process_csv_line(row)
        assert dec.accepted is False
        assert GuardFlag.MALFORMED_DELIMITER.value in dec.flags


def test_nan_inf_and_out_of_bounds_csv_and_ble() -> None:
    g_csv = StreamGuard(GuardConfig(fs_hz=360.0))
    assert g_csv.process_csv_line("0,0.000000,0.10000").accepted is True
    for bad in ("1,0.002778,nan", "1,0.002778,inf", "1,0.002778,-inf", "1,nan,0.10000"):
        dec = g_csv.process_csv_line(bad)
        assert dec.accepted is False
        assert dec.flags == (GuardFlag.NAN_INF_VALUE.value,)

    oob = g_csv.process_csv_line("1,0.002778,6.50000")
    assert oob.accepted is False
    assert GuardFlag.OUT_OF_BOUNDS.value in oob.flags

    g_ble = StreamGuard(GuardConfig(fs_hz=360.0))
    ok_pkt = pack_ble_frame(BLEFrame(seq=0, time_s=0.0, samples=(0.1, 0.2, 0.3)))
    nan_pkt = pack_ble_frame(BLEFrame(seq=1, time_s=0.01, samples=(0.1, float("nan"), 0.3)))
    inf_pkt = pack_ble_frame(BLEFrame(seq=1, time_s=0.01, samples=(0.1, float("inf"), 0.3)))
    oob_pkt = pack_ble_frame(BLEFrame(seq=1, time_s=0.01, samples=(0.1, -6.2, 0.3)))

    assert g_ble.process_ble_frame(ok_pkt).accepted is True
    for pkt in (nan_pkt, inf_pkt):
        dec = g_ble.process_ble_frame(pkt)
        assert dec.accepted is False
        assert dec.flags == (GuardFlag.NAN_INF_VALUE.value,)
    dec_oob = g_ble.process_ble_frame(oob_pkt)
    assert dec_oob.accepted is False
    assert GuardFlag.OUT_OF_BOUNDS.value in dec_oob.flags


def test_truncated_out_of_order_and_drop_gap_vectors(mit_bih_data: tuple) -> None:
    samples, fs_hz, _ = mit_bih_data
    for transport in ("csv", "ble"):
        for scenario, expected_flag in (
            ("truncated_frame", GuardFlag.TRUNCATED_FRAME.value),
            ("out_of_order_timestamp", GuardFlag.OUT_OF_ORDER_TIMESTAMP.value),
            ("packet_drop_burst", GuardFlag.PACKET_DROP_GAP.value),
            ("csv_injection", GuardFlag.CSV_INJECTION.value),
        ):
            res = fuzz_stream(samples, scenario, FuzzConfig(seed=42, transport=transport), fs_hz=fs_hz)
            _, _, metrics = StreamGuard(GuardConfig(fs_hz=fs_hz)).process_stream(
                res.wire_items, transport=transport
            )
            assert metrics.flag_counts.get(expected_flag, 0) > 0


@pytest.mark.parametrize("mains_hz", [50.0, 60.0])
@pytest.mark.parametrize("transport", ["csv", "ble"])
def test_powerline_interference_50hz_and_60hz(
    mit_bih_data: tuple,
    mains_hz: float,
    transport: str,
) -> None:
    samples, fs_hz, _ = mit_bih_data
    cfg = FuzzConfig(seed=42, transport=transport, powerline_hz=mains_hz)
    res = fuzz_stream(samples, "powerline_interference", cfg, fs_hz=fs_hz)
    _, _, metrics = StreamGuard(GuardConfig(fs_hz=fs_hz)).process_stream(
        res.wire_items, transport=transport
    )
    assert metrics.flag_counts.get(GuardFlag.POWERLINE_INTERFERENCE.value, 0) > 0


@pytest.mark.parametrize("transport", ["csv", "ble"])
def test_baseline_wander_detection(mit_bih_data: tuple, transport: str) -> None:
    samples, fs_hz, _ = mit_bih_data
    res = fuzz_stream(samples, "baseline_wander", FuzzConfig(seed=42, transport=transport), fs_hz=fs_hz)
    _, _, metrics = StreamGuard(GuardConfig(fs_hz=fs_hz)).process_stream(
        res.wire_items, transport=transport
    )
    assert metrics.flag_counts.get(GuardFlag.BASELINE_WANDER.value, 0) > 0


@pytest.mark.parametrize("transport", ["csv", "ble"])
def test_lead_off_flatline_and_saturation_distinct(mit_bih_data: tuple, transport: str) -> None:
    samples, fs_hz, _ = mit_bih_data
    res = fuzz_stream(samples, "lead_off", FuzzConfig(seed=42, transport=transport), fs_hz=fs_hz)
    _, _, metrics = StreamGuard(GuardConfig(fs_hz=fs_hz)).process_stream(
        res.wire_items, transport=transport
    )
    assert metrics.flag_counts.get(GuardFlag.LEAD_OFF_FLATLINE.value, 0) > 0
    assert metrics.flag_counts.get(GuardFlag.LEAD_OFF_SATURATION.value, 0) > 0


def test_lead_off_isolated_modes_do_not_overlap() -> None:
    g_flat = StreamGuard(GuardConfig(fs_hz=360.0))
    for i in range(60):
        dec = g_flat.process_csv_line(f"{i},{i / 360.0:.6f},0.00000")
    assert dec.accepted is False
    assert GuardFlag.LEAD_OFF_FLATLINE.value in dec.flags
    assert GuardFlag.LEAD_OFF_SATURATION.value not in dec.flags
    assert GuardFlag.WINDOW_REPLAY.value not in g_flat.get_metrics().flag_counts

    g_sat = StreamGuard(GuardConfig(fs_hz=360.0))
    for i in range(60):
        dec_sat = g_sat.process_csv_line(f"{i},{i / 360.0:.6f},5.00000")
    assert dec_sat.accepted is False
    assert GuardFlag.LEAD_OFF_SATURATION.value in dec_sat.flags
    assert GuardFlag.LEAD_OFF_FLATLINE.value not in dec_sat.flags


@pytest.mark.parametrize("transport", ["csv", "ble"])
def test_window_replay_and_protocol_dup_seq(mit_bih_data: tuple, transport: str) -> None:
    samples, fs_hz, _ = mit_bih_data
    res = fuzz_stream(samples, "window_replay", FuzzConfig(seed=42, transport=transport), fs_hz=fs_hz)
    _, _, metrics = StreamGuard(GuardConfig(fs_hz=fs_hz)).process_stream(
        res.wire_items, transport=transport
    )
    assert metrics.flag_counts.get(GuardFlag.WINDOW_REPLAY.value, 0) > 0
    assert metrics.flag_counts.get(GuardFlag.PROTOCOL_REPLAY_OR_DUP_SEQ.value, 0) > 0


@pytest.mark.parametrize("transport", ["csv", "ble"])
def test_all_scenarios_fuzzed_stream_benchmark(mit_bih_data: tuple, transport: str) -> None:
    samples, fs_hz, _ = mit_bih_data
    res = fuzz_stream(samples, "all", FuzzConfig(seed=42, transport=transport), fs_hz=fs_hz)
    _, _, metrics = StreamGuard(GuardConfig(fs_hz=fs_hz)).process_stream(
        res.wire_items, transport=transport
    )
    assert metrics.latency_us_p50 < 1000.0
    assert metrics.latency_us_p99 < 1000.0
    assert len(metrics.flag_counts) >= 10


def test_authenticated_ble_v2_all_scenarios_including_mac_spoof(mit_bih_data: tuple) -> None:
    samples, fs_hz, _ = mit_bih_data
    key = b"somyk-v2-auth-secret"
    res = fuzz_stream(samples, "all", FuzzConfig(seed=42, transport="ble", auth_key=key), fs_hz=fs_hz)
    assert "mac_spoof" in res.scenarios

    _, _, metrics = StreamGuard(GuardConfig.for_fs(fs_hz, auth_key=key)).process_stream(
        res.wire_items, transport="ble"
    )
    assert metrics.flag_counts.get(GuardFlag.MAC_MISMATCH.value, 0) > 0
    assert metrics.flag_counts.get(GuardFlag.DOWNGRADE_UNAUTHENTICATED.value, 0) > 0
    assert metrics.flag_counts.get(GuardFlag.WINDOW_REPLAY.value, 0) > 0
    assert metrics.flag_counts.get(GuardFlag.PROTOCOL_REPLAY_OR_DUP_SEQ.value, 0) > 0
    assert metrics.latency_us_p99 < 1000.0


def test_clean_and_fuzzed_edf_emg_1000hz(sample_csv_path) -> None:
    from somyk.protocol import load_samples

    edf_path = sample_csv_path.parent / "emg_sample.edf"
    samples, fs_hz, _ = load_samples(edf_path)
    assert fs_hz == 1000.0

    _, _, clean_metrics = StreamGuard(GuardConfig.for_fs(fs_hz)).process_stream(
        samples_to_csv_lines(samples), transport="csv"
    )
    assert clean_metrics.rejected_items == 0
    assert clean_metrics.flag_counts == {}

    res = fuzz_stream(samples, "all", FuzzConfig(seed=42, transport="csv"), fs_hz=fs_hz)
    _, _, fuzz_metrics = StreamGuard(GuardConfig.for_fs(fs_hz)).process_stream(
        res.wire_items, transport="csv"
    )
    assert fuzz_metrics.flag_counts.get(GuardFlag.POWERLINE_INTERFERENCE.value, 0) > 0
    assert fuzz_metrics.flag_counts.get(GuardFlag.BASELINE_WANDER.value, 0) > 0
    assert fuzz_metrics.flag_counts.get(GuardFlag.WINDOW_REPLAY.value, 0) > 0
    assert fuzz_metrics.latency_us_p99 < 1000.0
