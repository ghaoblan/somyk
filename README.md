# Somyk Core

[![CI](https://github.com/toilacobemongmo/somyk/actions/workflows/ci.yml/badge.svg)](https://github.com/toilacobemongmo/somyk/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](pyproject.toml)

Deterministic physiological data stream chaos fuzzer, real-time streaming sanitizer (`StreamGuard`), downstream clinical impact evaluator, and tamper-evident SHA-256 verification harness for **FDA 524B** and **ISO 14971** medical telemetry resilience testing.

**Zero third-party runtime dependencies** (pure Python 3.10+ standard library; `pytest` for tests).

## Architecture

```
samples/ecg_sample.csv  (PhysioNet MIT-BIH record 100, 360 Hz, 2880 samples)
samples/emg_sample.edf  (16-bit EDF EMG, 1000 Hz, 8000 samples)
        │
        ▼
  somyk.protocol        CSV + EDF/EDF+ loaders & BLE v1 (CRC-32) / v2 (HMAC-SHA256) codec
        │
        ▼
  somyk.fuzzer          Deterministic two-layer fault/attack injector (isolated PRNG seed)
        │                 ├─ Protocol/Crypto: CSV/DDE injection, NaN/Inf, truncated frames,
        │                 │                   out-of-order timestamps, drop bursts, mac_spoof
        │                 └─ Signal Layer:    50/60 Hz powerline, baseline wander,
        │                                     lead-off flatline/saturation, window replay
        ▼
  somyk.transport       In-memory or live UDP datagram streamer (UDPChaosSender / Loopback)
        │
        ▼
  somyk.guard           Real-time streaming verifier & microsecond latency profiler
        │
        ├─▶ somyk.clinical   Deterministic Pan-Tompkins R-peak & HR impact (Before vs After)
        └─▶ somyk.audit      SHA-256 hash-chained log & sealed JSON/Markdown audit reports
```

## Measured Benchmarks & Clinical Impact

Measured on Windows 11 / Python 3.13 against the included real **MIT-BIH record 100** (`samples/ecg_sample.csv`, 2880 samples @ 360 Hz) and **EDF EMG** (`samples/emg_sample.edf`, 8000 samples @ 1000 Hz) with `seed=42`:

| Run Profile | Detection | P50 Latency | P99 Latency | Clean False Positives |
| :--- | :---: | :---: | :---: | :---: |
| CSV (`ecg_sample.csv`, `--scenario all`) | **9/9** | **8.20 us** | **30.85 us** | **0 / 2880** |
| BLE v2 HMAC-SHA256 (`ecg_sample.csv`, `--auth-key`) | **10/10** | **45.40 us** | **136.53 us** | **0 / 288** |
| Live UDP Loopback (BLE v2 HMAC-SHA256) | **10/10** | **53.90 us** | **146.24 us** | **0 / 288** |
| EDF EMG (`emg_sample.edf`, 1000 Hz, `--scenario all`) | **9/9** | **8.20 us** | **61.70 us** | **0 / 8000** |

### Clinical Downstream Impact (Pan-Tompkins HR: Before vs After Guard)

Evaluating downstream Pan-Tompkins R-peak heart-rate estimation on `samples/ecg_sample.csv` under `--scenario all`:

| Pipeline Stage | Detected Beats | Estimated HR (bpm) | Abs Error vs Clean (bpm) | Parse Errors / Blocked |
| :--- | :---: | :---: | :---: | :---: |
| Clean MIT-BIH Baseline | 10 | 74.06 | 0.00 | 0 |
| Unprotected Consumer (CSV / BLE v2) | 6 | 226.77 | 152.71 | 10 / 11 parse errors |
| **Somyk Guarded Consumer** | **4** | **65.26** | **8.80** | **143.91 bpm error reduced** |

## Installation & Quickstart

```bash
pip install -e .[dev]
```

Run all scenarios with clinical Before-vs-After impact evaluation:

```bash
python cli.py run --input samples/ecg_sample.csv --scenario all --clinical-eval
# or via installed console entrypoint:
somyk run --input samples/ecg_sample.csv --scenario all --clinical-eval
```

Run authenticated BLE v2 (HMAC-SHA256) with `mac_spoof` & downgrade protection:

```bash
somyk run --input samples/ecg_sample.csv --scenario all --transport ble --auth-key demo-secret --clinical-eval
```

Run against an EDF/EDF+ binary recording (`1000 Hz` auto-detected & auto-scaled):

```bash
somyk run --input samples/emg_sample.edf --scenario all
```

Stream fuzzed telemetry over live localhost UDP (`--loopback`) or to a target host (`--target HOST:PORT`):

```bash
somyk stream --loopback --transport ble --auth-key demo-secret --clinical-eval
```

Verify tamper-evident audit report integrity:

```bash
somyk verify --report artifacts/audit_report.json
```

Run the test suite (`68` tests):

```bash
python -m pytest -v
```

## Scenarios & Regulatory Mapping

| Scenario | Layer | Injected Fault / Attack | Guard Flag(s) | Standard Reference |
| :--- | :--- | :--- | :--- | :--- |
| `powerline_interference` | Signal | Narrowband 50/60 Hz mains interference | `POWERLINE_INTERFERENCE` | ISO 14971 |
| `baseline_wander` | Signal | Sub-1 Hz electrode/respiration baseline drift | `BASELINE_WANDER` | ISO 14971 |
| `lead_off` | Signal | Sustained flatline (`0 mV`) and rail saturation (`+/-5 mV`) | `LEAD_OFF_FLATLINE`, `LEAD_OFF_SATURATION` | ISO 14971 |
| `window_replay` | Signal / Protocol | Normal-sinus window replay & duplicate-sequence frame replay | `WINDOW_REPLAY`, `PROTOCOL_REPLAY_OR_DUP_SEQ` | FDA 524B |
| `csv_injection` | Protocol | OWASP formula/DDE payloads (`=cmd\|...`) & malformed delimiters | `CSV_INJECTION`, `MALFORMED_DELIMITER` | FDA 524B |
| `nan_inf` | Protocol | Non-finite IEEE-754 / text values (`NaN`, `Inf`, `-Inf`) | `NAN_INF_VALUE` | ISO 14971 |
| `truncated_frame` | Protocol | Cut CSV rows or truncated BLE headers/payloads/CRCs | `TRUNCATED_FRAME` | FDA 524B / ISO 14971 |
| `out_of_order_timestamp` | Protocol | Backward / equal timestamps | `OUT_OF_ORDER_TIMESTAMP` | FDA 524B |
| `packet_drop_burst` | Protocol | Contiguous row/frame drop gap | `PACKET_DROP_GAP` | ISO 14971 |
| `mac_spoof` | Crypto / Protocol | Forged BLE v2 payload (valid CRC, bad HMAC) + v1 downgrade | `MAC_MISMATCH`, `DOWNGRADE_UNAUTHENTICATED` | FDA 524B |

## Packaging & PyPI Release

```bash
python -m pip wheel --no-deps --no-build-isolation . -w dist
python -m twine upload dist/*
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
