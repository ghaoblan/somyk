# Changelog

All notable changes to **Somyk Core** are documented in this file.

## [0.2.0] - 2026-12-03

### Added
- **Apache-2.0 License** (`LICENSE`), GitHub Actions CI matrix across Python 3.10–3.13, and PyPI-ready `pyproject.toml` packaging (`somyk` console entrypoint).
- **EDF / EDF+ Reader** (`load_edf_samples`, `load_samples`): pure-stdlib 16-bit integer EDF decoder with unit scaling (`uV`/`mV`/`V`), tested with included PhysioNet-style EMG recording (`samples/emg_sample.edf`, 8000 samples @ 1000 Hz).
- **Authenticated BLE v2 Wire Format** (`BLE_AUTH_VERSION = 2`): 16-byte truncated HMAC-SHA256 authentication tag + CRC-32 trailer with `MAC_MISMATCH`, `DOWNGRADE_UNAUTHENTICATED`, and `AUTH_KEY_REQUIRED` protocol verification and `mac_spoof` attack injector.
- **Clinical Impact Evaluator** (`somyk.clinical`): deterministic Pan-Tompkins R-peak & HR comparison (`evaluate_clinical_impact`, `--clinical-eval`) measuring downstream heart-rate estimation before vs after `StreamGuard`.
- **Live UDP Streaming Harness** (`somyk.transport`, `somyk stream`): real UDP datagram sender/receiver and localhost loopback verification (`UDPChaosSender`, `UDPGatewayReceiver`, `run_udp_loopback`).
- **`GuardConfig.for_fs(fs_hz)`** helper scaling flatline, powerline Goertzel, and baseline-wander windows to arbitrary sampling rates.

### Improved
- **`StreamGuard` Powerline Flag Latching**: holds `POWERLINE_INTERFERENCE` state continuously between Goertzel step evaluations so every contaminated sample in a hum window is flagged in O(1) time.

## [0.1.0] - 2026-12-03

### Added
- Initial release of `somyk-core` (CSV + BLE v1 protocol codec, deterministic two-layer chaos fuzzer, `StreamGuard` real-time sanitizer with microsecond latency tracking, SHA-256 hash-chained audit report & CLI).
