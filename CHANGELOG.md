# Changelog

All notable changes to **Somyk Core** are documented in this file.

## [0.3.0] - 2026-12-03

### Added
- **Ground-truth fault spans** (`somyk.fuzzer.FaultSpan`, `FuzzResult.fault_spans`): exact
  `[start_sample, end_sample)` / `[start_time_s, end_time_s)` / wire-index intervals for every
  injected fault and attack.
- **Event-level evaluation** (`somyk.evaluation`): per-scenario TP / FP / FN, precision, recall,
  F1 and detection latency (samples and ms) scored strictly inside each fault interval;
  clean-region false-alarm episodes; mask agreement for real-noise recordings.
- **Pan-Tompkins QRS detector** (`somyk.qrs`): pure-stdlib 5-15 Hz band-pass, derivative,
  squaring, 150 ms MWI, adaptive thresholds, T-wave discrimination and search-back
  (99.7 % Se / 99.5 % PPV on the 48 MIT-BIH records), plus EC57-style beat matching.
- **R-peak clinical impact** (`somyk.clinical.evaluate_rpeak_impact`): Sensitivity / PPV
  (+/-150 ms) against reference annotations for clean, fuzzed-unguarded, guarded and
  strict-quarantine states, with explicit sample and beat retention.
- **PhysioNet benchmark** (`benchmarks/fetch_physionet.py`, `benchmarks/run_physionet_benchmark.py`):
  reproducible MIT-BIH (48 records) + NSTDB benchmark producing `benchmarks/BENCHMARK_REPORT.md`
  and `benchmarks/benchmark_results.json`. Optional extra: `pip install -e .[bench]`.
- `NOTICE` with PhysioNet ODC-By 1.0 attribution; regulatory disclaimer in `README.md`.

### Changed
- **Audit report schema 1.2.0**: `scenario_verification` status is now event-level
  (`DETECTED` only if every injected span was flagged inside its own interval, else
  `PARTIAL` / `MISSED`) and carries TP/FP/FN/precision/recall/F1/latency; new
  `event_evaluation` and `fault_spans` sections. The v0.2 check (flag present anywhere in
  the stream) is kept only as `observed_counts`.
- **BASELINE_WANDER detector** (`GuardConfig.baseline_mode="median_velocity"`, default): two-stage
  running-median baseline (200 ms -> 600 ms) with a drift-velocity threshold selected on
  arrhythmic records 108/203/208. The v0.2 0.5 s running mean vs. a fixed first-window
  reference produced hundreds of alarm episodes per hour on unaltered MIT-BIH records and
  remains available as `baseline_mode="legacy_mean"`.
- `GuardConfig.for_fs` scales the window-replay memory to 120 s of history (v0.2 kept 4096
  digests, ~11 s at 360 Hz, so replays of older data were missed) and accepts overrides.
- **POWERLINE_INTERFERENCE detector**: Goertzel analysis moved into `PowerlineTracker` (sample-for-
  sample identical to v0.2 under the legacy settings) with two new gates, a minimum sinusoid
  amplitude (`powerline_min_amplitude_mV`, default 0.04 mV) and `powerline_persistence`. Every v0.2
  alarm on unaltered MIT-BIH was a 7-16 uV 60 Hz residue in quiet segments; with the amplitude gate
  the energy-ratio threshold drops from 0.25 to 0.05, cutting alarms on unaltered records while
  raising recall for small injected hum (selection documented in `benchmarks/BENCHMARK_REPORT.md`).
- Default `pytest` runs no longer assert sub-millisecond wall-clock latency (flaky on shared or
  loaded CPUs); they enforce a 10 ms sanity bound. The strict 1 ms contract is in
  `tests/test_perf_strict.py` (`SOMYK_STRICT_PERF=1 pytest -m strict_perf`).
- Documented the clinical flag-handling policy: integrity/protocol/electrode failures are hard
  rejects; `BASELINE_WANDER`, `POWERLINE_INTERFERENCE` and `PACKET_DROP_GAP` are advisory
  annotations on delivered samples.
- `clinical.detect_r_peaks` now uses the Pan-Tompkins detector. With a robust detector the
  v0.2 README claim of a ~144 bpm heart-rate error reduction on the 8-s sample no longer
  holds; that figure was an artifact of the fragile percentile-threshold detector.

### Fixed
- Injection manifest indices for protocol-layer events were recorded before lower-index
  insertions and therefore pointed at the wrong wire items; they now index the final stream.
- `packet_drop_burst` manifest entries now locate the first surviving item after the gap.
- CI installs `setuptools` and `wheel` before `pip install --no-build-isolation`.
- `samples/emg_sample.edf` is documented as synthetic (it was described as PhysioNet-style).

## [0.2.0] - 2026-12-03

### Added
- **Apache-2.0 License** (`LICENSE`), GitHub Actions CI matrix across Python 3.10-3.13, and PyPI-ready `pyproject.toml` packaging (`somyk` console entrypoint).
- **EDF / EDF+ Reader** (`load_edf_samples`, `load_samples`): pure-stdlib 16-bit integer EDF decoder with unit scaling (`uV`/`mV`/`V`), tested with the included synthetic EMG recording (`samples/emg_sample.edf`, 8000 samples @ 1000 Hz).
- **Authenticated BLE v2 Wire Format** (`BLE_AUTH_VERSION = 2`): 16-byte truncated HMAC-SHA256 authentication tag + CRC-32 trailer with `MAC_MISMATCH`, `DOWNGRADE_UNAUTHENTICATED`, and `AUTH_KEY_REQUIRED` protocol verification and `mac_spoof` attack injector.
- **Clinical Impact Evaluator** (`somyk.clinical`): deterministic Pan-Tompkins R-peak & HR comparison (`evaluate_clinical_impact`, `--clinical-eval`) measuring downstream heart-rate estimation before vs after `StreamGuard`.
- **Live UDP Streaming Harness** (`somyk.transport`, `somyk stream`): real UDP datagram sender/receiver and localhost loopback verification (`UDPChaosSender`, `UDPGatewayReceiver`, `run_udp_loopback`).
- **`GuardConfig.for_fs(fs_hz)`** helper scaling flatline, powerline Goertzel, and baseline-wander windows to arbitrary sampling rates.

### Improved
- **`StreamGuard` Powerline Flag Latching**: holds `POWERLINE_INTERFERENCE` state continuously between Goertzel step evaluations so every contaminated sample in a hum window is flagged in O(1) time.

## [0.1.0] - 2026-12-03

### Added
- Initial release of `somyk-core` (CSV + BLE v1 protocol codec, deterministic two-layer chaos fuzzer, `StreamGuard` real-time sanitizer with microsecond latency tracking, SHA-256 hash-chained audit report & CLI).
