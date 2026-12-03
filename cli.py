"""CLI entrypoint for Somyk Core chaos fuzzing, stream verification, and audit checking."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from somyk.audit import (  # noqa: E402
    build_audit_report,
    verify_audit_report,
    write_audit_artifacts,
)
from somyk.fuzzer import FuzzConfig, fuzz_stream  # noqa: E402
from somyk.guard import GuardConfig, StreamGuard  # noqa: E402
from somyk.protocol import load_csv_samples  # noqa: E402


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="somyk",
        description="Somyk Core: physiological stream chaos fuzzer & integrity verification harness.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="Run chaos fuzzer + StreamGuard + tamper-evident audit.")
    run_p.add_argument(
        "--input",
        default="samples/ecg_sample.csv",
        help="Path to clean input ECG CSV (default: samples/ecg_sample.csv).",
    )
    run_p.add_argument(
        "--scenario",
        default="all",
        help="Scenario(s): all, protocol, signal, or comma-separated names (default: all).",
    )
    run_p.add_argument(
        "--transport",
        choices=("csv", "ble"),
        default="csv",
        help="Wire transport format (default: csv).",
    )
    run_p.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Deterministic PRNG seed (default: 42).",
    )
    run_p.add_argument(
        "--powerline-hz",
        type=float,
        default=60.0,
        help="Powerline interference frequency in Hz, e.g. 50 or 60 (default: 60.0).",
    )
    run_p.add_argument(
        "--fs",
        type=float,
        default=None,
        help="Override sampling rate in Hz (default: auto-detect from CSV).",
    )
    run_p.add_argument(
        "--out-dir",
        default="artifacts",
        help="Directory to write audit_report.json and audit_report.md (default: artifacts).",
    )

    ver_p = sub.add_parser("verify", help="Verify cryptographic seal & hash chain of audit_report.json.")
    ver_p.add_argument(
        "--report",
        required=True,
        help="Path to audit_report.json to verify.",
    )
    return parser


def _cmd_run(args: argparse.Namespace) -> int:
    samples, detected_fs, input_sha256 = load_csv_samples(args.input)
    fs_hz = args.fs if args.fs is not None else detected_fs

    fuzz_cfg = FuzzConfig(
        seed=args.seed,
        transport=args.transport,
        powerline_hz=args.powerline_hz,
    )
    fuzz_res = fuzz_stream(
        samples=samples,
        scenarios=args.scenario,
        config=fuzz_cfg,
        fs_hz=fs_hz,
    )

    guard = StreamGuard(GuardConfig(fs_hz=fs_hz))
    decisions, sanitized, metrics = guard.process_stream(
        fuzz_res.wire_items,
        transport=fuzz_res.transport,
    )

    report = build_audit_report(
        input_path=str(args.input),
        input_sha256=input_sha256,
        mutated_stream_sha256=fuzz_res.mutated_sha256,
        transport=fuzz_res.transport,
        seed=fuzz_res.seed,
        fs_hz=fs_hz,
        scenarios=fuzz_res.scenarios,
        sample_count=len(samples),
        events=fuzz_res.events,
        decisions=decisions,
        sanitized_samples=sanitized,
        metrics=metrics,
    )
    json_path, md_path = write_audit_artifacts(report, args.out_dir)

    digests = report["digests"]
    scenarios = report["scenario_verification"]
    detected_cnt = sum(1 for row in scenarios if row["status"] == "DETECTED")

    print("=== SOMYK CORE VERIFICATION HARNESS ===")
    print(f"Input           : {args.input} ({len(samples)} samples @ {fs_hz} Hz)")
    print(f"Transport / Seed: {fuzz_res.transport.upper()} / seed={fuzz_res.seed}")
    print(f"Scenarios       : {', '.join(fuzz_res.scenarios)}")
    print("")
    print("--- Stream Metrics & Latency ---")
    print(
        f"Items           : total={metrics.total_items}, accepted={metrics.accepted_items}, "
        f"rejected={metrics.rejected_items}, flagged={metrics.flagged_items}"
    )
    print(f"Emitted Samples : {metrics.emitted_samples}")
    print(
        f"Latency (us)    : min={metrics.latency_us_min:.2f}, mean={metrics.latency_us_mean:.2f}, "
        f"P50={metrics.latency_us_p50:.2f}, P95={metrics.latency_us_p95:.2f}, "
        f"P99={metrics.latency_us_p99:.2f}, max={metrics.latency_us_max:.2f}"
    )
    print("")
    print(f"--- Scenario Matrix ({detected_cnt}/{len(scenarios)} DETECTED) ---")
    for row in scenarios:
        obs = ", ".join(f"{k}={v}" for k, v in row["observed_counts"].items())
        print(f"  [{row['status']:8s}] {row['scenario']:24s} ({row['standard_ref']}) -> {obs}")
    print("")
    print("--- Tamper-Evident Digests (SHA-256) ---")
    print(f"input_sha256          : {digests['input_sha256']}")
    print(f"mutated_stream_sha256 : {digests['mutated_stream_sha256']}")
    print(f"sanitized_sha256      : {digests['sanitized_stream_sha256']}")
    print(f"guard_flags_sha256    : {digests['guard_flags_sha256']}")
    print(f"chain_head_sha256     : {digests['chain_head_sha256']}")
    print(f"report_seal_sha256    : {report['report_seal_sha256']}")
    print("")
    print(f"Artifacts written: {json_path}, {md_path}")
    return 0 if detected_cnt == len(scenarios) else 2


def _cmd_verify(args: argparse.Namespace) -> int:
    ok, errors = verify_audit_report(args.report)
    if ok:
        print(f"PASS: Audit report verified intact ({args.report}).")
        return 0
    print(f"FAIL: Audit report verification failed ({args.report}):")
    for err in errors:
        print(f"  - {err}")
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "run":
        return _cmd_run(args)
    if args.command == "verify":
        return _cmd_verify(args)
    parser.error(f"Unknown command {args.command!r}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
