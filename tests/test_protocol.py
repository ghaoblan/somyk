"""Tests for CSV loading/serialization and binary BLE frame codec."""
from __future__ import annotations

import math
import struct
import zlib
from pathlib import Path

import pytest

from somyk.protocol import (
    BLE_HEADER_STRUCT,
    BLE_MAGIC,
    BLEFrame,
    ProtocolError,
    Sample,
    load_csv_samples,
    load_edf_samples,
    load_samples,
    pack_ble_frame,
    samples_to_ble_frames,
    samples_to_csv_lines,
    serialize_ble_stream,
    serialize_csv_stream,
    sha256_bytes,
    unpack_ble_frame,
)


def test_load_real_mit_bih_csv(sample_csv_path: Path) -> None:
    samples, fs_hz, file_sha = load_csv_samples(sample_csv_path)
    assert len(samples) == 2880
    assert fs_hz == 360.0
    assert samples[0].seq == 0
    assert samples[-1].seq == 2879
    assert len(file_sha) == 64
    assert file_sha == sha256_bytes(sample_csv_path.read_bytes())


def test_load_three_column_csv_roundtrip(tmp_path: Path) -> None:
    orig = [Sample(seq=10 + i, time_s=i / 360.0, ecg_mV=0.125 * math.sin(i)) for i in range(25)]
    csv_bytes = serialize_csv_stream(samples_to_csv_lines(orig))
    p = tmp_path / "three_col.csv"
    p.write_bytes(csv_bytes)

    loaded, fs_hz, digest = load_csv_samples(p)
    assert len(loaded) == len(orig)
    assert loaded[0].seq == 10
    assert loaded[-1].seq == 34
    assert fs_hz == 360.0
    assert digest == sha256_bytes(csv_bytes)


@pytest.mark.parametrize(
    "content",
    [
        "",
        "foo,bar\n1,2\n",
        "time_s,ecg_mV\n",
        "time_s,ecg_mV\n0.0,nan\n",
        "time_s,ecg_mV\n0.0,0.1,0.2\n",
    ],
)
def test_load_csv_rejects_invalid_clean_files(tmp_path: Path, content: str) -> None:
    p = tmp_path / "bad.csv"
    p.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError):
        load_csv_samples(p)


def test_ble_frame_pack_unpack_roundtrip() -> None:
    frame = BLEFrame(seq=42, time_s=1.25, samples=(-0.145, 0.0, 0.84, -0.51))
    raw = pack_ble_frame(frame)
    decoded = unpack_ble_frame(raw)

    assert decoded.seq == 42
    assert decoded.version == 1
    assert decoded.time_s == pytest.approx(1.25, abs=1e-9)
    assert len(decoded.samples) == 4
    for actual, expected in zip(decoded.samples, frame.samples):
        assert actual == pytest.approx(expected, abs=1e-6)


def test_ble_frame_protocol_errors() -> None:
    raw = pack_ble_frame(BLEFrame(seq=7, time_s=0.5, samples=(0.1, -0.2, 0.3)))

    with pytest.raises(ProtocolError) as exc_short:
        unpack_ble_frame(b"S")
    assert exc_short.value.code == "TRUNCATED_FRAME"

    with pytest.raises(ProtocolError) as exc_hdr:
        unpack_ble_frame(raw[:10])
    assert exc_hdr.value.code == "TRUNCATED_FRAME"

    with pytest.raises(ProtocolError) as exc_pay:
        unpack_ble_frame(raw[:24])
    assert exc_pay.value.code == "TRUNCATED_FRAME"

    with pytest.raises(ProtocolError) as exc_crc_cut:
        unpack_ble_frame(raw[:-2])
    assert exc_crc_cut.value.code == "TRUNCATED_FRAME"

    with pytest.raises(ProtocolError) as exc_magic:
        unpack_ble_frame(b"XX" + raw[2:])
    assert exc_magic.value.code == "BAD_MAGIC"

    bad_ver = pack_ble_frame(BLEFrame(seq=7, time_s=0.5, samples=(0.1, 0.2), version=99))
    with pytest.raises(ProtocolError) as exc_ver:
        unpack_ble_frame(bad_ver)
    assert exc_ver.value.code == "UNSUPPORTED_VERSION"

    with pytest.raises(ProtocolError) as exc_extra:
        unpack_ble_frame(raw + b"\x00")
    assert exc_extra.value.code == "LENGTH_MISMATCH"

    zero_hdr = BLE_HEADER_STRUCT.pack(BLE_MAGIC, 1, 7, 0.5, 0)
    zero_crc = struct.pack("<I", zlib.crc32(zero_hdr) & 0xFFFFFFFF)
    with pytest.raises(ProtocolError) as exc_zero:
        unpack_ble_frame(zero_hdr + zero_crc)
    assert exc_zero.value.code == "LENGTH_MISMATCH"

    corrupted = bytearray(raw)
    corrupted[19] ^= 0xFF
    with pytest.raises(ProtocolError) as exc_crc:
        unpack_ble_frame(bytes(corrupted))
    assert exc_crc.value.code == "CRC_MISMATCH"


def test_samples_to_ble_frames_and_stream_hash(mit_bih_data: tuple) -> None:
    samples, _, _ = mit_bih_data
    frames_a = samples_to_ble_frames(samples[:100], samples_per_frame=10)
    frames_b = samples_to_ble_frames(samples[:100], samples_per_frame=10)
    assert len(frames_a) == 10
    assert sha256_bytes(serialize_ble_stream(frames_a)) == sha256_bytes(serialize_ble_stream(frames_b))


def test_ble_v2_hmac_authentication_and_errors() -> None:
    key = b"somyk-device-hmac-key"
    wrong_key = b"wrong-hmac-key"
    frame = BLEFrame(seq=11, time_s=0.25, samples=(-0.12, 0.34, 0.88))
    v2_raw = pack_ble_frame(frame, auth_key=key)

    decoded = unpack_ble_frame(v2_raw, auth_key=key)
    assert decoded.version == 2
    assert decoded.seq == 11
    assert decoded.samples[2] == pytest.approx(0.88, abs=1e-6)

    with pytest.raises(ProtocolError) as exc_req:
        unpack_ble_frame(v2_raw, auth_key=None)
    assert exc_req.value.code == "AUTH_KEY_REQUIRED"

    with pytest.raises(ProtocolError) as exc_mac:
        unpack_ble_frame(v2_raw, auth_key=wrong_key)
    assert exc_mac.value.code == "MAC_MISMATCH"

    # Recompute CRC after tampering payload without updating HMAC -> MAC_MISMATCH
    forged = bytearray(v2_raw)
    forged[18] ^= 0x10
    crc_off = len(forged) - 4
    struct.pack_into("<I", forged, crc_off, zlib.crc32(memoryview(forged)[:crc_off]) & 0xFFFFFFFF)
    with pytest.raises(ProtocolError) as exc_forged:
        unpack_ble_frame(bytes(forged), auth_key=key)
    assert exc_forged.value.code == "MAC_MISMATCH"

    # Downgrade v1 frame rejected when auth_key is enforced
    v1_raw = pack_ble_frame(frame, auth_key=None)
    with pytest.raises(ProtocolError) as exc_down:
        unpack_ble_frame(v1_raw, auth_key=key)
    assert exc_down.value.code == "DOWNGRADE_UNAUTHENTICATED"


def test_load_edf_emg_sample_and_auto_dispatch(sample_csv_path: Path, tmp_path: Path) -> None:
    edf_path = sample_csv_path.parent / "emg_sample.edf"
    samples, fs_hz, digest = load_edf_samples(edf_path, channel=0)
    assert len(samples) == 8000
    assert fs_hz == 1000.0
    assert digest == sha256_bytes(edf_path.read_bytes())

    disp_samples, disp_fs, disp_sha = load_samples(edf_path)
    assert len(disp_samples) == 8000
    assert disp_fs == 1000.0
    assert disp_sha == digest

    with pytest.raises(ValueError):
        load_edf_samples(edf_path, channel=1)

    bad_edf = tmp_path / "broken.edf"
    bad_edf.write_bytes(b"short")
    with pytest.raises(ValueError):
        load_edf_samples(bad_edf)
