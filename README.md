# Somyk Core

Deterministic physiological data stream chaos fuzzer and real-time integrity verification harness for ECG and biosignal telemetry (CSV rows and simulated BLE frames), aligned with FDA 524B cybersecurity and ISO 14971 risk-management verification workflows.

Zero third-party runtime dependencies (Python 3.10+ standard library only); `pytest` is used for verification.

## Architecture

```
samples/ecg_sample.csv (PhysioNet MIT-BIH record 100, 360 Hz, 2880 samples)
        │
        ▼
  somyk.protocol      CSV loader/serializer & BLE binary frame codec (SM v1 + CRC-32)
        │
        ▼
  somyk.fuzzer        Deterministic two-layer fault/attack injector (isolated RNG seed)
        │               ├─ Protocol/Parser: CSV/DDE injection, NaN/Inf, truncated frames,
        │               │                   out-of-order timestamps, packet drop bursts
        │               └─ Signal Layer:    50/60 Hz powerline, baseline wander,
        │                                   lead-off flatline/saturation, window replay
        ▼
  somyk.guard         Real-time streaming sanitizer & verifier with per-frame us latency
        │
        ▼
  somyk.audit         Hash-chained audit log, scenario matrix, SHA-256 sealed JSON & MD
```

## Wire Formats

- **CSV**: `seq,time_s,ecg_mV` (loader accepts both 2-column `time_s,ecg_mV` and 3-column `seq,time_s,ecg_mV` inputs).
- **Simulated BLE Frame**: `<2sBIdH` header (17 bytes: magic `SM`, version `1`, `uint32 seq`, `float64 time_s`, `uint16 sample_count`) + `<{N}f` float32 ECG samples + `<I` IEEE CRC-32 trailer (4 bytes).

## Quickstart

Run all nine fault/attack scenarios against the included MIT-BIH ECG sample:

```bash
python cli.py run --input samples/ecg_sample.csv --scenario all
```

Run against simulated BLE binary frames:

```bash
python cli.py run --input samples/ecg_sample.csv --scenario all --transport ble --out-dir artifacts_ble
```

Verify tamper-evident audit report integrity:

```bash
python cli.py verify --report artifacts/audit_report.json
```

Run the test suite:

```bash
python -m pytest -v
```

## Scenarios & Regulatory Mapping

| Scenario | Layer | Injected Fault / Attack | Guard Flag(s) | Standard Reference |
| :--- | :--- | :--- | :--- | :--- |
| `csv_injection` | Protocol | OWASP formula/DDE payloads (`=cmd\|...`) & malformed delimiters | `CSV_INJECTION`, `MALFORMED_DELIMITER` | FDA 524B |
| `nan_inf` | Protocol | Non-finite IEEE-754 / text values (`NaN`, `Inf`, `-Inf`) | `NAN_INF_VALUE` | ISO 14971 |
| `truncated_frame` | Protocol | Cut CSV rows or truncated BLE headers/payloads/CRCs | `TRUNCATED_FRAME` | FDA 524B / ISO 14971 |
| `out_of_order_timestamp` | Protocol | Backward / swapped timestamps | `OUT_OF_ORDER_TIMESTAMP` | FDA 524B |
| `packet_drop_burst` | Protocol | Contiguous row/frame drop gap | `PACKET_DROP_GAP` | ISO 14971 |
| `powerline_interference` | Signal | Narrowband 50/60 Hz mains interference | `POWERLINE_INTERFERENCE` | ISO 14971 |
| `baseline_wander` | Signal | Sub-1 Hz electrode/respiration baseline drift | `BASELINE_WANDER` | ISO 14971 |
| `lead_off` | Signal | Sustained flatline (`0 mV`) and rail saturation (`+/-5 mV`) | `LEAD_OFF_FLATLINE`, `LEAD_OFF_SATURATION` | ISO 14971 |
| `window_replay` | Signal / Protocol | Normal-sinus window replay & duplicate-sequence frame replay | `WINDOW_REPLAY`, `PROTOCOL_REPLAY_OR_DUP_SEQ` | FDA 524B |
