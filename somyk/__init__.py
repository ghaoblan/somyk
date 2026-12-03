"""Somyk Core: deterministic physiological data stream chaos fuzzer & verifier."""
from somyk.audit import (
    GENESIS_HASH,
    SCHEMA_VERSION,
    build_audit_chain,
    build_audit_report,
    render_markdown_report,
    verify_audit_report,
    write_audit_artifacts,
)
from somyk.fuzzer import (
    ALL_SCENARIOS,
    PROTOCOL_SCENARIOS,
    SIGNAL_SCENARIOS,
    FuzzConfig,
    FuzzResult,
    InjectionEvent,
    fuzz_stream,
    resolve_scenarios,
)
from somyk.guard import (
    GuardConfig,
    GuardDecision,
    GuardFlag,
    GuardMetrics,
    StreamGuard,
)
from somyk.protocol import (
    BLEFrame,
    ProtocolError,
    Sample,
    load_csv_samples,
    pack_ble_frame,
    samples_to_ble_frames,
    samples_to_csv_lines,
    sha256_bytes,
    unpack_ble_frame,
)

__version__ = "0.1.0"

__all__ = [
    "ALL_SCENARIOS",
    "BLEFrame",
    "FuzzConfig",
    "FuzzResult",
    "GENESIS_HASH",
    "GuardConfig",
    "GuardDecision",
    "GuardFlag",
    "GuardMetrics",
    "InjectionEvent",
    "PROTOCOL_SCENARIOS",
    "ProtocolError",
    "SCHEMA_VERSION",
    "SIGNAL_SCENARIOS",
    "Sample",
    "StreamGuard",
    "build_audit_chain",
    "build_audit_report",
    "fuzz_stream",
    "load_csv_samples",
    "pack_ble_frame",
    "render_markdown_report",
    "resolve_scenarios",
    "samples_to_ble_frames",
    "samples_to_csv_lines",
    "sha256_bytes",
    "unpack_ble_frame",
    "verify_audit_report",
    "write_audit_artifacts",
]
