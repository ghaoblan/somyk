"""Wire protocol codecs and sample loaders for CSV and simulated BLE ECG streams."""
from __future__ import annotations

import csv
import hashlib
import io
import math
import statistics
import struct
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

CSV_HEADER = "seq,time_s,ecg_mV"

BLE_MAGIC = b"SM"
BLE_VERSION = 1
BLE_HEADER_FMT = "<2sBIdH"
BLE_CRC_FMT = "<I"
BLE_HEADER_STRUCT = struct.Struct(BLE_HEADER_FMT)  # 17 bytes
BLE_CRC_STRUCT = struct.Struct(BLE_CRC_FMT)        # 4 bytes
BLE_MIN_FRAME_BYTES = BLE_HEADER_STRUCT.size + BLE_CRC_STRUCT.size  # 21 bytes


@dataclass(frozen=True, slots=True)
class Sample:
    """Single physiological telemetry sample."""

    seq: int
    time_s: float
    ecg_mV: float


@dataclass(frozen=True, slots=True)
class BLEFrame:
    """Simulated BLE GATT notification payload carrying N float32 samples."""

    seq: int
    time_s: float
    samples: tuple[float, ...]
    version: int = BLE_VERSION


class ProtocolError(ValueError):
    """Structured wire-level protocol error raised by BLE frame decoding."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def sha256_bytes(data: bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest for bytes."""
    return hashlib.sha256(data).hexdigest()


def estimate_fs_hz(samples: Sequence[Sample], default_fs: float = 360.0) -> float:
    """Estimate sampling frequency in Hz from inlier inter-sample time deltas."""
    if len(samples) < 2:
        return default_fs
    deltas = [
        samples[i + 1].time_s - samples[i].time_s
        for i in range(len(samples) - 1)
        if samples[i + 1].time_s > samples[i].time_s
    ]
    if not deltas:
        return default_fs
    median_dt = statistics.median(deltas)
    if median_dt <= 0.0:
        return default_fs
    inliers = [d for d in deltas if 0.5 * median_dt <= d <= 2.0 * median_dt]
    mean_dt = sum(inliers) / len(inliers) if inliers else median_dt
    return round(1.0 / mean_dt, 2)


def load_csv_samples(path: str | Path) -> tuple[list[Sample], float, str]:
    """Load clean physiological ECG samples from a 2-col or 3-col CSV file.

    Supports headers ``time_s,ecg_mV`` (assigning monotonic ``seq`` starting at 0)
    or ``seq,time_s,ecg_mV``. Returns ``(samples, fs_hz, input_sha256)``.
    """
    raw_bytes = Path(path).read_bytes()
    input_sha256 = sha256_bytes(raw_bytes)
    text = raw_bytes.decode("utf-8")

    reader = csv.reader(io.StringIO(text))
    header: list[str] | None = None
    for row in reader:
        if row and any(cell.strip() for cell in row):
            header = [cell.strip().lower() for cell in row]
            break

    if header is None:
        raise ValueError(f"CSV file is empty: {path}")

    if header == ["time_s", "ecg_mv"]:
        mode = 2
    elif header == ["seq", "time_s", "ecg_mv"]:
        mode = 3
    else:
        raise ValueError(
            f"Unsupported CSV header {header!r}; expected 'time_s,ecg_mV' or 'seq,time_s,ecg_mV'."
        )

    samples: list[Sample] = []
    for line_no, row in enumerate(reader, start=2):
        if not row or not any(cell.strip() for cell in row):
            continue
        if len(row) != mode:
            raise ValueError(f"Line {line_no}: expected {mode} columns, got {len(row)}")
        if mode == 2:
            seq = len(samples)
            time_s = float(row[0])
            ecg_mv = float(row[1])
        else:
            seq = int(row[0])
            time_s = float(row[1])
            ecg_mv = float(row[2])
        if not (math.isfinite(time_s) and math.isfinite(ecg_mv)):
            raise ValueError(f"Line {line_no}: non-finite value in clean input CSV")
        samples.append(Sample(seq=seq, time_s=time_s, ecg_mV=ecg_mv))

    if not samples:
        raise ValueError(f"CSV file contains no data rows: {path}")

    fs_hz = estimate_fs_hz(samples)
    return samples, fs_hz, input_sha256


def format_csv_row(sample: Sample) -> str:
    """Serialize one Sample into canonical CSV row text."""
    return f"{sample.seq},{sample.time_s:.6f},{sample.ecg_mV:.5f}"


def samples_to_csv_lines(samples: Sequence[Sample]) -> list[str]:
    """Convert Samples into canonical CSV data lines (without header)."""
    return [format_csv_row(s) for s in samples]


def serialize_csv_stream(lines: Sequence[str], include_header: bool = True) -> bytes:
    """Serialize CSV data lines to UTF-8 bytes for deterministic stream hashing."""
    all_lines = [CSV_HEADER, *lines] if include_header else list(lines)
    return ("\n".join(all_lines) + "\n").encode("utf-8")


def pack_ble_frame(frame: BLEFrame) -> bytes:
    """Encode a BLEFrame into binary wire bytes with CRC-32 trailer."""
    count = len(frame.samples)
    if count == 0 or count > 65535:
        raise ValueError(f"BLEFrame sample count must be in 1..65535, got {count}")
    if not (0 <= frame.seq <= 0xFFFFFFFF):
        raise ValueError(f"BLEFrame seq must fit uint32, got {frame.seq}")
    if not (0 <= frame.version <= 0xFF):
        raise ValueError(f"BLEFrame version must fit uint8, got {frame.version}")

    header = BLE_HEADER_STRUCT.pack(
        BLE_MAGIC,
        frame.version,
        frame.seq,
        float(frame.time_s),
        count,
    )
    payload = struct.pack(f"<{count}f", *(float(x) for x in frame.samples))
    body = header + payload
    crc = zlib.crc32(body) & 0xFFFFFFFF
    return body + BLE_CRC_STRUCT.pack(crc)


def unpack_ble_frame(raw: bytes) -> BLEFrame:
    """Decode and validate binary BLE frame bytes.

    Raises ProtocolError with structured .code on magic, version, truncation,
    length, or CRC-32 mismatch.
    """
    n = len(raw)
    if n < 2:
        raise ProtocolError("TRUNCATED_FRAME", f"Frame too short ({n} bytes) before magic check")

    if raw[:2] != BLE_MAGIC:
        raise ProtocolError("BAD_MAGIC", f"Invalid BLE magic bytes: {raw[:2]!r}")

    if n < BLE_MIN_FRAME_BYTES:
        raise ProtocolError(
            "TRUNCATED_FRAME",
            f"Frame truncated in header/trailer ({n} < {BLE_MIN_FRAME_BYTES} bytes)",
        )

    _, version, seq, time_s, count = BLE_HEADER_STRUCT.unpack_from(raw, 0)
    if version != BLE_VERSION:
        raise ProtocolError("UNSUPPORTED_VERSION", f"Unsupported BLE protocol version {version}")

    if count == 0:
        raise ProtocolError("LENGTH_MISMATCH", "BLE frame declared 0 samples")

    expected_len = BLE_HEADER_STRUCT.size + (4 * count) + BLE_CRC_STRUCT.size
    if n < expected_len:
        raise ProtocolError(
            "TRUNCATED_FRAME",
            f"BLE frame truncated: got {n} bytes, expected {expected_len}",
        )
    if n > expected_len:
        raise ProtocolError(
            "LENGTH_MISMATCH",
            f"BLE frame trailing bytes: got {n} bytes, expected {expected_len}",
        )

    body_end = n - BLE_CRC_STRUCT.size
    (actual_crc,) = BLE_CRC_STRUCT.unpack_from(raw, body_end)
    expected_crc = zlib.crc32(memoryview(raw)[:body_end]) & 0xFFFFFFFF
    if actual_crc != expected_crc:
        raise ProtocolError(
            "CRC_MISMATCH",
            f"BLE CRC-32 mismatch: expected 0x{expected_crc:08x}, got 0x{actual_crc:08x}",
        )

    samples = struct.unpack_from(f"<{count}f", raw, BLE_HEADER_STRUCT.size)
    return BLEFrame(seq=seq, time_s=time_s, samples=samples, version=version)


def samples_to_ble_frames(
    samples: Sequence[Sample],
    samples_per_frame: int = 10,
) -> list[bytes]:
    """Chunk sequential Samples into serialized BLE frames."""
    if samples_per_frame <= 0:
        raise ValueError(f"samples_per_frame must be positive, got {samples_per_frame}")

    frames: list[bytes] = []
    for idx in range(0, len(samples), samples_per_frame):
        chunk = samples[idx : idx + samples_per_frame]
        frame = BLEFrame(
            seq=len(frames),
            time_s=chunk[0].time_s,
            samples=tuple(s.ecg_mV for s in chunk),
        )
        frames.append(pack_ble_frame(frame))
    return frames


def serialize_ble_stream(frames: Sequence[bytes]) -> bytes:
    """Length-prefix a sequence of BLE frame byte blobs for deterministic SHA-256 hashing."""
    parts = [BLE_CRC_STRUCT.pack(len(frame)) + frame for frame in frames]
    return b"".join(parts)
