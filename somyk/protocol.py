"""Wire protocol codecs and sample loaders for CSV, EDF/EDF+, and simulated BLE streams."""
from __future__ import annotations

import csv
import hashlib
import hmac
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
BLE_AUTH_VERSION = 2
BLE_MAC_BYTES = 16
BLE_HEADER_FMT = "<2sBIdH"
BLE_CRC_FMT = "<I"
BLE_HEADER_STRUCT = struct.Struct(BLE_HEADER_FMT)  # 17 bytes
BLE_CRC_STRUCT = struct.Struct(BLE_CRC_FMT)        # 4 bytes
BLE_MIN_FRAME_BYTES = BLE_HEADER_STRUCT.size + BLE_CRC_STRUCT.size  # 21 bytes
BLE_MIN_AUTH_FRAME_BYTES = BLE_HEADER_STRUCT.size + BLE_MAC_BYTES + BLE_CRC_STRUCT.size  # 37 bytes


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
    """Load clean physiological samples from a 2-col or 3-col CSV file.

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


def _edf_read_fields(raw: bytes, offset: int, count: int, width: int) -> list[str]:
    return [
        raw[offset + i * width : offset + (i + 1) * width].decode("ascii", errors="strict").strip()
        for i in range(count)
    ]


def _unit_to_mv_scale(physical_dim: str) -> float:
    dim = physical_dim.strip().lower()
    if dim in ("uv", "\u00b5v", "microvolt", "microvolts"):
        return 0.001
    if dim in ("v", "volt", "volts"):
        return 1000.0
    return 1.0


def load_edf_samples(path: str | Path, channel: int = 0) -> tuple[list[Sample], float, str]:
    """Load physiological samples from an EDF/EDF+ binary file using pure stdlib."""
    raw = Path(path).read_bytes()
    input_sha256 = sha256_bytes(raw)
    if len(raw) < 256:
        raise ValueError(f"Truncated EDF header ({len(raw)} < 256 bytes): {path}")

    try:
        header_bytes = int(raw[184:192].decode("ascii").strip())
        num_records = int(raw[236:244].decode("ascii").strip())
        record_dur_s = float(raw[244:252].decode("ascii").strip())
        num_signals = int(raw[252:256].decode("ascii").strip())
    except ValueError as exc:
        raise ValueError(f"Malformed EDF header fields in {path}: {exc}") from exc

    if num_signals <= 0 or record_dur_s <= 0.0:
        raise ValueError(f"Invalid EDF geometry: ns={num_signals}, duration={record_dur_s}")
    expected_hdr = 256 * (num_signals + 1)
    if header_bytes < expected_hdr or len(raw) < header_bytes:
        raise ValueError(
            f"Corrupt or truncated EDF signal header: header_bytes={header_bytes}, len={len(raw)}"
        )
    if channel < 0 or channel >= num_signals:
        raise ValueError(f"EDF channel index {channel} out of range [0, {num_signals - 1}]")

    off = 256
    labels = _edf_read_fields(raw, off, num_signals, 16)
    off += 16 * num_signals
    off += 80 * num_signals  # transducer type
    phys_dims = _edf_read_fields(raw, off, num_signals, 8)
    off += 8 * num_signals
    pmin = [float(x) for x in _edf_read_fields(raw, off, num_signals, 8)]
    off += 8 * num_signals
    pmax = [float(x) for x in _edf_read_fields(raw, off, num_signals, 8)]
    off += 8 * num_signals
    dmin = [int(x) for x in _edf_read_fields(raw, off, num_signals, 8)]
    off += 8 * num_signals
    dmax = [int(x) for x in _edf_read_fields(raw, off, num_signals, 8)]
    off += 8 * num_signals
    off += 80 * num_signals  # prefiltering
    nsamp = [int(x) for x in _edf_read_fields(raw, off, num_signals, 8)]

    if labels[channel].lower() == "edf annotations":
        raise ValueError(f"EDF channel {channel} ({labels[channel]!r}) is annotations, not signal data")

    ch_samples_per_rec = nsamp[channel]
    if ch_samples_per_rec <= 0:
        raise ValueError(f"EDF channel {channel} has non-positive samples/record: {ch_samples_per_rec}")

    dig_span = dmax[channel] - dmin[channel]
    if dig_span == 0:
        raise ValueError(f"EDF channel {channel} has zero digital range")

    record_bytes = sum(nsamp) * 2
    if record_bytes <= 0:
        raise ValueError("EDF data record size is zero")

    if num_records < 0:
        num_records = (len(raw) - header_bytes) // record_bytes
    required_len = header_bytes + num_records * record_bytes
    if num_records == 0 or len(raw) < required_len:
        raise ValueError(
            f"Truncated EDF data payload: need {required_len} bytes, have {len(raw)}"
        )

    gain = (pmax[channel] - pmin[channel]) / dig_span
    unit_scale = _unit_to_mv_scale(phys_dims[channel])
    ch_pmin = pmin[channel]
    ch_dmin = dmin[channel]
    ch_byte_offset = sum(nsamp[:channel]) * 2
    rec_struct = struct.Struct(f"<{ch_samples_per_rec}h")
    fs_hz = round(ch_samples_per_rec / record_dur_s, 2)
    dt = 1.0 / fs_hz

    samples: list[Sample] = []
    seq = 0
    for rec_idx in range(num_records):
        rec_start = header_bytes + rec_idx * record_bytes + ch_byte_offset
        digitals = rec_struct.unpack_from(raw, rec_start)
        for d in digitals:
            phys_mv = (ch_pmin + (d - ch_dmin) * gain) * unit_scale
            samples.append(Sample(seq=seq, time_s=round(seq * dt, 6), ecg_mV=phys_mv))
            seq += 1

    return samples, fs_hz, input_sha256


def load_samples(path: str | Path, channel: int = 0) -> tuple[list[Sample], float, str]:
    """Load clean physiological samples from CSV or EDF/EDF+ based on file extension."""
    suffix = Path(path).suffix.lower()
    if suffix in (".edf", ".edf+"):
        return load_edf_samples(path, channel=channel)
    return load_csv_samples(path)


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


def _compute_ble_mac(auth_key: bytes, body: bytes) -> bytes:
    return hmac.new(auth_key, body, hashlib.sha256).digest()[:BLE_MAC_BYTES]


def pack_ble_frame(frame: BLEFrame, auth_key: bytes | None = None) -> bytes:
    """Encode a BLEFrame into v1 (CRC-32) or v2 (HMAC-SHA256 + CRC-32) wire bytes."""
    count = len(frame.samples)
    if count == 0 or count > 65535:
        raise ValueError(f"BLEFrame sample count must be in 1..65535, got {count}")
    if not (0 <= frame.seq <= 0xFFFFFFFF):
        raise ValueError(f"BLEFrame seq must fit uint32, got {frame.seq}")

    version = frame.version
    if auth_key is not None and version == BLE_VERSION:
        version = BLE_AUTH_VERSION

    if not (0 <= version <= 0xFF):
        raise ValueError(f"BLEFrame version must fit uint8, got {version}")

    header = BLE_HEADER_STRUCT.pack(
        BLE_MAGIC,
        version,
        frame.seq,
        float(frame.time_s),
        count,
    )
    payload = struct.pack(f"<{count}f", *(float(x) for x in frame.samples))
    body = header + payload
    if auth_key is not None and version == BLE_AUTH_VERSION:
        authenticated = body + _compute_ble_mac(auth_key, body)
    else:
        authenticated = body
    crc = zlib.crc32(authenticated) & 0xFFFFFFFF
    return authenticated + BLE_CRC_STRUCT.pack(crc)


def unpack_ble_frame(raw: bytes, auth_key: bytes | None = None) -> BLEFrame:
    """Decode and validate binary BLE v1/v2 frame bytes.

    Raises ProtocolError with structured .code on magic, version, truncation,
    length, CRC-32, downgrade, missing key, or HMAC-SHA256 mismatch.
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
    if version not in (BLE_VERSION, BLE_AUTH_VERSION):
        raise ProtocolError("UNSUPPORTED_VERSION", f"Unsupported BLE protocol version {version}")

    if count == 0:
        raise ProtocolError("LENGTH_MISMATCH", "BLE frame declared 0 samples")

    mac_len = BLE_MAC_BYTES if version == BLE_AUTH_VERSION else 0
    payload_end = BLE_HEADER_STRUCT.size + (4 * count)
    expected_len = payload_end + mac_len + BLE_CRC_STRUCT.size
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

    crc_offset = n - BLE_CRC_STRUCT.size
    (actual_crc,) = BLE_CRC_STRUCT.unpack_from(raw, crc_offset)
    expected_crc = zlib.crc32(memoryview(raw)[:crc_offset]) & 0xFFFFFFFF
    if actual_crc != expected_crc:
        raise ProtocolError(
            "CRC_MISMATCH",
            f"BLE CRC-32 mismatch: expected 0x{expected_crc:08x}, got 0x{actual_crc:08x}",
        )

    if version == BLE_VERSION and auth_key is not None:
        raise ProtocolError(
            "DOWNGRADE_UNAUTHENTICATED",
            "Unauthenticated BLE v1 frame received while HMAC authentication is enforced",
        )

    if version == BLE_AUTH_VERSION:
        if auth_key is None:
            raise ProtocolError(
                "AUTH_KEY_REQUIRED",
                "Authenticated BLE v2 frame received without configured auth_key",
            )
        actual_mac = raw[payload_end:crc_offset]
        expected_mac = _compute_ble_mac(auth_key, raw[:payload_end])
        if not hmac.compare_digest(actual_mac, expected_mac):
            raise ProtocolError("MAC_MISMATCH", "BLE HMAC-SHA256 authentication failed")

    samples = struct.unpack_from(f"<{count}f", raw, BLE_HEADER_STRUCT.size)
    return BLEFrame(seq=seq, time_s=time_s, samples=samples, version=version)


def samples_to_ble_frames(
    samples: Sequence[Sample],
    samples_per_frame: int = 10,
    auth_key: bytes | None = None,
) -> list[bytes]:
    """Chunk sequential Samples into serialized BLE v1 or v2 frames."""
    if samples_per_frame <= 0:
        raise ValueError(f"samples_per_frame must be positive, got {samples_per_frame}")

    frames: list[bytes] = []
    version = BLE_AUTH_VERSION if auth_key is not None else BLE_VERSION
    for idx in range(0, len(samples), samples_per_frame):
        chunk = samples[idx : idx + samples_per_frame]
        frame = BLEFrame(
            seq=len(frames),
            time_s=chunk[0].time_s,
            samples=tuple(s.ecg_mV for s in chunk),
            version=version,
        )
        frames.append(pack_ble_frame(frame, auth_key=auth_key))
    return frames


def serialize_ble_stream(frames: Sequence[bytes]) -> bytes:
    """Length-prefix a sequence of BLE frame byte blobs for deterministic SHA-256 hashing."""
    parts = [BLE_CRC_STRUCT.pack(len(frame)) + frame for frame in frames]
    return b"".join(parts)
