# Somyk Core

[![CI](https://github.com/ghaoblan/somyk/actions/workflows/ci.yml/badge.svg)](https://github.com/ghaoblan/somyk/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](pyproject.toml)

**Somyk** tests how wearable and medical telemetry pipelines hold up when biosignal streams go wrong. Feed it a clean ECG or EMG recording and it deterministically injects sensor faults (50/60 Hz hum, baseline drift, lead-off) alongside protocol and security attacks (packet drops, replay, CSV injection, forged BLE frames). Its real-time `StreamGuard` blocks integrity failures, flags signal-quality issues, measures downstream R-peak and heart-rate impact, and seals the run in a SHA-256 hash-chained audit report. Built in pure Python 3.10+ with zero runtime dependencies (`pytest` for tests, `wfdb` only for the optional PhysioNet benchmark), with indicative mappings to **FDA 524B** and **ISO 14971** engineering concerns.

> [!IMPORTANT]
> **Regulatory disclaimer.** Somyk is an engineering test harness. It is **not** a medical device,
> it is **not** clinically validated, and running it does **not** certify, demonstrate or imply
> compliance with FDA section 524B, the FDA premarket cybersecurity guidance, ISO 14971, IEC 62304
> or any other regulation or standard. Scenario-to-standard mappings are indicative engineering
> labels, not regulatory determinations. Any use of its outputs in a regulatory submission is the
> sole responsibility of the manufacturer and its qualified regulatory and clinical experts.

## Architecture

```
samples/ecg_sample.csv  (PhysioNet MIT-BIH record 100, 360 Hz, 2880 samples, ODC-By 1.0)
samples/emg_sample.edf  (synthetic 16-bit EDF EMG-like signal, 1000 Hz, 8000 samples)
        │
        ▼
  somyk.protocol        CSV + EDF/EDF+ loaders & BLE v1 (CRC-32) / v2 (HMAC-SHA256) codec
        │
        ▼
  somyk.fuzzer          Deterministic two-layer fault/attack injector (isolated PRNG seed)
        │                 + exact ground-truth FaultSpan intervals (samples, seconds, wire items)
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
        ├─▶ somyk.evaluation Event-level TP/FP/FN, precision/recall/F1, detection latency
        ├─▶ somyk.qrs        Pure-stdlib Pan-Tompkins QRS detector + EC57-style beat matching
        ├─▶ somyk.clinical   R-peak Se/PPV & retention: clean vs fuzzed vs guarded
        └─▶ somyk.audit      SHA-256 hash-chained log & sealed JSON/Markdown audit reports
```

## Measured Benchmarks

### PhysioNet event-level benchmark (MIT-BIH 48 records + NSTDB)

Full method, per-scenario tables, provenance digests and limitations:
[`benchmarks/BENCHMARK_REPORT.md`](benchmarks/BENCHMARK_REPORT.md) (generated from
[`benchmarks/benchmark_results.json`](benchmarks/benchmark_results.json)). Each injected fault is scored
strictly inside its ground-truth interval; FP = alarm episodes of the scenario's flags outside every
fault span. Headline numbers (192 fuzzed 60-s windows per transport, seed 2026):

| Metric | CSV | BLE v2 (HMAC) |
| :--- | :---: | :---: |
| Micro precision / recall / F1 (all scenarios) | 0.862 / 0.998 / 0.925 | 0.874 / 0.998 / 0.932 |
| Protocol, crypto, lead-off and replay scenarios | P = R = 1.000 | P = R = 1.000 |
| `powerline_interference` precision / recall | 0.985 / 1.000 | 0.980 / 1.000 |
| `baseline_wander` precision / recall | 0.383 / 0.979 | 0.385 / 0.979 |
| R-peak beat errors: unguarded -> guarded -> strict quarantine | 929 -> 470 -> 1406 | 934 -> 472 -> 1438 |
| Beat retention: guarded / strict quarantine | 98.2 % / 92.9 % | 98.0 % / 92.5 % |
| Sequential guard latency (P50 / P95 / P99) | 9.1 / 32.1 / 50.7 us (1,036,608 rows) | 57.9 / 172.5 / 278.9 us (104,208 frames) |

- The bundled Pan-Tompkins detector scores **Se 99.74 % / PPV 99.52 %** on the clean 48 records.
- On **unaltered** recordings `BASELINE_WANDER` fires **64.5 episodes/h** (v0.2 detector: 302.9/h) and
  `POWERLINE_INTERFERENCE` fires **1.08 episodes/h** (down from 40.8/h in v0.2 after adding the 0.04 mV
  Goertzel amplitude gate and lowering the energy-ratio threshold to 0.05). MIT-BIH contains real,
  unlabelled wander and mains residue, so these rates are an upper bound on false alarms and explain
  why `baseline_wander` precision remains below 1.

#### Clinical Flag-Handling Policy (Hard Reject vs Advisory)

`StreamGuard` separates **integrity failures** (`accepted=False`) from **signal-quality annotations**
(`accepted=True` with advisory flags):

- **Hard reject (drop & alert):** cryptographic, protocol, parser, replay, and electrode-failure flags
  (`BAD_MAGIC`, `UNSUPPORTED_VERSION`, `LENGTH_MISMATCH`, `CRC_MISMATCH`, `MAC_MISMATCH`,
  `DOWNGRADE_UNAUTHENTICATED`, `AUTH_KEY_REQUIRED`, `CSV_INJECTION`, `MALFORMED_DELIMITER`,
  `TRUNCATED_FRAME`, `NAN_INF_VALUE`, `PROTOCOL_REPLAY_OR_DUP_SEQ`, `OUT_OF_ORDER_TIMESTAMP`,
  `WINDOW_REPLAY`, `LEAD_OFF_FLATLINE`, `LEAD_OFF_SATURATION`, `OUT_OF_BOUNDS`).
- **Advisory annotation (keep, annotate, or down-weight — never drop):** `BASELINE_WANDER`,
  `POWERLINE_INTERFERENCE`, and `PACKET_DROP_GAP`.

Downstream consumers should preserve advisory-flagged samples. On the **192 fuzzed MIT-BIH windows**,
keeping advisory flags (`guarded`) halves beat errors (CSV `929 -> 470`, `98.2 %` beat retention; BLE v2
`934 -> 472`, `98.0 %`), whereas dropping all flagged samples (`guarded_strict`) worsens beat errors
(`1406` CSV / `1438` BLE v2, `92.9 %` / `92.5 %` retention). Under real electrode-motion noise
(**NSTDB `em` at 6 dB**, records 118 + 119):

- **Unguarded consumer:** Se `98.35 %` / PPV `82.33 %` (`100.00 %` beat retention)
- **Guarded, advisory flags kept (default policy):** Se `89.88 %` / PPV `83.09 %` (`96.45 %` beat
  retention) — the remaining Se drop vs unguarded comes from hard `OUT_OF_BOUNDS` / `LEAD_OFF_SATURATION`
  rejections on extreme motion spikes (1.81 % of `118e06`, 0.79 % of `119e06`) plus QRS detector resets
  across gaps
- **Guarded, strict quarantine (all flagged samples dropped):** Se `56.54 %` / PPV `92.46 %` (`71.67 %`
  beat retention)

### Bundled 8-s sample (`samples/`, seed 42)

Single-machine runs on Windows 11 / Python 3.13 (latency is per wire item: one CSV row, or one 10-sample
BLE frame; it varies with machine load):

| Run Profile | Event-level Detection | FP / Clean Items Flagged | P50 Latency | P99 Latency |
| :--- | :---: | :---: | :---: | :---: |
| CSV (`ecg_sample.csv`, `--scenario all`) | 9/9 scenarios, 10/10 spans | 0 / 0 of 999 | 9.7 us | 53.4 us |
| BLE v2 HMAC-SHA256 (`--auth-key`) | 10/10 scenarios, 11/11 spans | 0 / 0 of 89 | 61.7 us | 155.3 us |
| Live UDP loopback (BLE v2) | 10/10 scenarios, 11/11 spans | 0 / 0 of 89 | 66.3 us | 227.5 us |
| EDF EMG (synthetic, 1000 Hz) | 9/9 scenarios, 10/10 spans | 0 / 0 of 2639 | 10.4 us | 71.9 us |

The 8-s sample packs every fault into a few seconds, so only a few hundred to a thousand clean items remain
for false-alarm measurement; use the PhysioNet benchmark for meaningful precision figures.

`--clinical-eval` on the CSV run (Pan-Tompkins HR, strict quarantine policy): clean 10 beats / 73.9 bpm;
unprotected consumer 11 beats / 82.0 bpm (8.0 bpm error, 10 parse errors); guarded 5 beats / 67.9 bpm
(6.1 bpm error). The v0.2 README reported a ~144 bpm error reduction here; that figure was an artifact of
the previous fragile R-peak detector and is withdrawn.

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

Export a CycloneDX 1.5 or SPDX 2.3 JSON Software Bill of Materials (SBOM):

```bash
somyk sbom --format cyclonedx --output artifacts/sbom.cdx.json
somyk sbom --format spdx --output artifacts/sbom.spdx.json
# Reproducible stdout export including installed Python environment packages:
somyk sbom --deterministic --include-env --output -
```

Run in Docker (non-root `python:3.12-slim` image):

```bash
docker build -t somyk-core .
docker run --rm somyk-core run --input samples/ecg_sample.csv --scenario all --out-dir /tmp/out
docker run --rm somyk-core sbom --format cyclonedx --output - > sbom.cdx.json
```

Run the test suite (CI/shared-CPU safe: enforces a generous 10 ms per-item sanity latency guard):

```bash
python -m pytest -v
```

Run the opt-in strict `< 1 ms` wall-clock latency contract on an idle machine (exact `P50`/`P95`/`P99`
measurements are in [`benchmarks/BENCHMARK_REPORT.md`](benchmarks/BENCHMARK_REPORT.md)):

```bash
SOMYK_STRICT_PERF=1 python -m pytest -m strict_perf -v
```

Reproduce the PhysioNet event-level benchmark (downloads ~120 MB into the gitignored `benchmarks/data/`):

```bash
pip install -e .[bench]
python benchmarks/fetch_physionet.py
python benchmarks/run_physionet_benchmark.py            # full run, ~13 min on 6 cores
python benchmarks/run_physionet_benchmark.py --quick    # smoke subset, ~1 min
```

## Scenarios & Indicative Regulatory Mapping

The "Standard Reference" column is an engineering label indicating which concern a scenario exercises; it is not a statement of conformity (see the disclaimer above).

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

## Data & Attribution

- `samples/ecg_sample.csv` is an 8-s excerpt of record 100 of the **MIT-BIH Arrhythmia Database**
  (PhysioNet, [ODC-By 1.0](https://opendatacommons.org/licenses/by/1-0/)). Cite: Moody GB, Mark RG.
  *The impact of the MIT-BIH Arrhythmia Database.* IEEE Eng Med Biol 20(3):45-50 (2001),
  doi:[10.13026/C2F305](https://doi.org/10.13026/C2F305); and Goldberger AL et al. *PhysioBank,
  PhysioToolkit, and PhysioNet.* Circulation 101(23):e215-e220 (2000).
- The benchmark additionally downloads the **MIT-BIH Noise Stress Test Database** (ODC-By 1.0):
  Moody GB, Muldrow WE, Mark RG. *A noise stress test for arrhythmia detectors.* Computers in
  Cardiology 11:381-384 (1984), doi:[10.13026/C2HS3T](https://doi.org/10.13026/C2HS3T). PhysioNet
  data are fetched at run time and are not redistributed in this repository.
- `samples/emg_sample.edf` is a synthetic EMG-like signal generated by the authors.

See [`NOTICE`](NOTICE) for full attribution.

## Packaging & PyPI Release

```bash
python -m pip wheel --no-deps --no-build-isolation . -w dist
python -m twine upload dist/*
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
