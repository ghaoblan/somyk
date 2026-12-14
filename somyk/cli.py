"""CLI entrypoint for Somyk Core chaos fuzzing, UDP streaming, and audit verification."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from somyk.audit import (
    build_audit_report,
    verify_audit_report,
    write_audit_artifacts,
)
from somyk.clinical import evaluate_clinical_impact
from somyk.fuzzer import FuzzConfig, fuzz_stream
from somyk.guard import GuardConfig, StreamGuard
from somyk.protocol import load_samples
from somyk.sbom import (
    CYCLONEDX_SPEC_VERSION,
    SPDX_VERSION,
    build_cyclonedx_sbom,
    build_spdx_sbom,
    serialize_sbom,
    write_sbom,
)
from somyk.transport import UDPChaosSender, run_udp_loopback


def _add_pipeline_args(parser: argparse.ArgumentParser, default_transport: str, default_out: str) -> None:
    parser.add_argument(
        "--input",
        default="samples/ecg_sample.csv",
        help="Path to clean input CSV or EDF/EDF+ file (default: samples/ecg_sample.csv).",
    )
    parser.add_argument(
        "--channel",
        type=int,
        default=0,
        help="Channel index for EDF/EDF+ files (default: 0).",
    )
    parser.add_argument(
        "--scenario",
        default="all",
        help="Scenario(s): all, protocol, signal, crypto, or comma-separated names (default: all).",
    )
    parser.add_argument(
        "--transport",
        choices=("csv", "ble"),
        default=default_transport,
        help=f"Wire transport format (default: {default_transport}).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Deterministic PRNG seed (default: 42).",
    )
    parser.add_argument(
        "--powerline-hz",
        type=float,
        default=60.0,
        help="Powerline interference frequency in Hz, e.g. 50 or 60 (default: 60.0).",
    )
    parser.add_argument(
        "--fs",
        type=float,
        default=None,
        help="Override sampling rate in Hz (default: auto-detect from input).",
    )
    parser.add_argument(
        "--auth-key",
        default=None,
        help="Shared secret string enabling BLE v2 HMAC-SHA256 frame authentication.",
    )
    parser.add_argument(
        "--clinical-eval",
        action="store_true",
        help="Evaluate downstream Pan-Tompkins HR error before vs after StreamGuard.",
    )
    parser.add_argument(
        "--out-dir",
        default=default_out,
        help=f"Directory to write audit_report.json and audit_report.md (default: {default_out}).",
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="somyk",
        description="Somyk Core: physiological stream chaos fuzzer & integrity verification harness.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="Run chaos fuzzer + StreamGuard + tamper-evident audit.")
    _add_pipeline_args(run_p, default_transport="csv", default_out="artifacts")

    stream_p = sub.add_parser("stream", help="Stream fuzzed telemetry over live UDP (loopback or target).")
    _add_pipeline_args(stream_p, default_transport="ble", default_out="artifacts_udp")
    mode = stream_p.add_mutually_exclusive_group()
    mode.add_argument(
        "--loopback",
        action="store_true",
        help="Run localhost UDP sender + UDPGatewayReceiver loopback verification (default).",
    )
    mode.add_argument(
        "--target",
        default=None,
        help="Send fuzzed UDP datagrams to external HOST:PORT (no local audit report).",
    )
    stream_p.add_argument(
        "--interval-ms",
        type=float,
        default=0.0,
        help="Inter-packet delay in milliseconds during UDP streaming (default: 0.0).",
    )

    ver_p = sub.add_parser("verify", help="Verify cryptographic seal & hash chain of audit_report.json.")
    ver_p.add_argument(
        "--report",
        required=True,
        help="Path to audit_report.json to verify.",
    )

    sbom_p = sub.add_parser("sbom", help="Export a CycloneDX 1.5 or SPDX 2.3 JSON Software Bill of Materials.")
    sbom_p.add_argument(
        "--format",
        choices=("cyclonedx", "spdx"),
        default="cyclonedx",
        help="SBOM specification format (default: cyclonedx).",
    )
    sbom_p.add_argument(
        "--output",
        default=None,
        help=(
            "Output JSON path (default: artifacts/sbom.cdx.json for cyclonedx, "
            "artifacts/sbom.spdx.json for spdx). Use '-' to print raw JSON to stdout."
        ),
    )
    sbom_p.add_argument(
        "--include-env",
        action="store_true",
        help="Include third-party packages installed in the active Python environment.",
    )
    sbom_p.add_argument(
        "--deterministic",
        action="store_true",
        help="Omit volatile timestamps/host info and derive deterministic IDs.",
    )
    return parser


def _parse_host_port(spec: str) -> tuple[str, int]:
    if ":" not in spec:
        raise ValueError(f"Expected HOST:PORT target specification, got {spec!r}")
    host, port_str = spec.rsplit(":", 1)
    port = int(port_str)
    if not host or not (1 <= port <= 65535):
        raise ValueError(f"Invalid HOST:PORT target {spec!r}")
    return host, port


def _print_and_save_summary(
    *,
    title: str,
    args: argparse.Namespace,
    samples_count: int,
    fs_hz: float,
    input_sha256: str,
    fuzz_res,
    decisions,
    sanitized,
    metrics,
    samples,
    auth_key: bytes | None,
) -> int:
    clinical_dict = None
    clinical_obj = None
    if args.clinical_eval:
        clinical_obj = evaluate_clinical_impact(
            clean_samples=samples,
            wire_items=fuzz_res.wire_items,
            decisions=decisions,
            transport=fuzz_res.transport,
            fs_hz=fs_hz,
            auth_key=auth_key,
        )
        clinical_dict = clinical_obj.to_dict()

    report = build_audit_report(
        input_path=str(args.input),
        input_sha256=input_sha256,
        mutated_stream_sha256=fuzz_res.mutated_sha256,
        transport=fuzz_res.transport,
        seed=fuzz_res.seed,
        fs_hz=fs_hz,
        scenarios=fuzz_res.scenarios,
        sample_count=samples_count,
        events=fuzz_res.events,
        decisions=decisions,
        sanitized_samples=sanitized,
        metrics=metrics,
        clinical_impact=clinical_dict,
        fault_spans=fuzz_res.fault_spans,
        samples_per_frame=fuzz_res.samples_per_frame,
    )
    json_path, md_path = write_audit_artifacts(report, args.out_dir)

    digests = report["digests"]
    scenarios = report["scenario_verification"]
    detected_cnt = sum(1 for row in scenarios if row["status"] == "DETECTED")
    auth_label = "HMAC-SHA256 (v2)" if (fuzz_res.transport == "ble" and auth_key) else "none"

    print(f"=== {title} ===")
    print(f"Input           : {args.input} ({samples_count} samples @ {fs_hz} Hz)")
    print(f"Transport / Auth: {fuzz_res.transport.upper()} / {auth_label} / seed={fuzz_res.seed}")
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
    print(f"--- Event-Level Scenario Matrix ({detected_cnt}/{len(scenarios)} DETECTED) ---")
    for row in scenarios:
        lat = "n/a" if row["latency_ms_p50"] is None else f"{row['latency_ms_p50']:.1f} ms"
        print(
            f"  [{row['status']:8s}] {row['scenario']:24s} TP={row['tp']} FP={row['fp']} FN={row['fn']} "
            f"P={row['precision']} R={row['recall']} F1={row['f1']} latency_p50={lat} ({row['standard_ref']})"
        )

    if clinical_obj is not None:
        print("")
        print("--- Clinical HR Impact (Pan-Tompkins Before vs After Guard) ---")
        print(
            f"Clean Baseline  : {clinical_obj.baseline_beats} beats, "
            f"{clinical_obj.baseline_hr_bpm:.2f} bpm"
        )
        print(
            f"Unprotected     : {clinical_obj.unprotected_beats} beats, "
            f"{clinical_obj.unprotected_hr_bpm:.2f} bpm "
            f"(abs err={clinical_obj.unprotected_hr_error_bpm:.2f} bpm, "
            f"parse_errors={clinical_obj.unprotected_parse_errors})"
        )
        print(
            f"Guarded         : {clinical_obj.guarded_beats} beats, "
            f"{clinical_obj.guarded_hr_bpm:.2f} bpm "
            f"(abs err={clinical_obj.guarded_hr_error_bpm:.2f} bpm, "
            f"error reduced by {clinical_obj.hr_error_reduction_bpm:.2f} bpm)"
        )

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


def _cmd_run(args: argparse.Namespace) -> int:
    samples, detected_fs, input_sha256 = load_samples(args.input, channel=args.channel)
    fs_hz = args.fs if args.fs is not None else detected_fs
    auth_key = args.auth_key.encode("utf-8") if args.auth_key else None

    fuzz_res = fuzz_stream(
        samples=samples,
        scenarios=args.scenario,
        config=FuzzConfig(
            seed=args.seed,
            transport=args.transport,
            powerline_hz=args.powerline_hz,
            auth_key=auth_key,
        ),
        fs_hz=fs_hz,
    )
    guard = StreamGuard(GuardConfig.for_fs(fs_hz, auth_key=auth_key))
    decisions, sanitized, metrics = guard.process_stream(
        fuzz_res.wire_items,
        transport=fuzz_res.transport,
    )
    return _print_and_save_summary(
        title="SOMYK CORE VERIFICATION HARNESS",
        args=args,
        samples_count=len(samples),
        fs_hz=fs_hz,
        input_sha256=input_sha256,
        fuzz_res=fuzz_res,
        decisions=decisions,
        sanitized=sanitized,
        metrics=metrics,
        samples=samples,
        auth_key=auth_key,
    )


def _cmd_stream(args: argparse.Namespace) -> int:
    samples, detected_fs, input_sha256 = load_samples(args.input, channel=args.channel)
    fs_hz = args.fs if args.fs is not None else detected_fs
    auth_key = args.auth_key.encode("utf-8") if args.auth_key else None

    fuzz_res = fuzz_stream(
        samples=samples,
        scenarios=args.scenario,
        config=FuzzConfig(
            seed=args.seed,
            transport=args.transport,
            powerline_hz=args.powerline_hz,
            auth_key=auth_key,
        ),
        fs_hz=fs_hz,
    )

    if args.target:
        host, port = _parse_host_port(args.target)
        sent = UDPChaosSender().send_stream(
            fuzz_res.wire_items,
            target=(host, port),
            transport=fuzz_res.transport,
            interval_ms=args.interval_ms,
            send_eof=True,
        )
        print(
            f"Streamed {sent} {fuzz_res.transport.upper()} datagrams to {host}:{port} "
            f"(mutated_sha256={fuzz_res.mutated_sha256})"
        )
        return 0

    guard = StreamGuard(GuardConfig.for_fs(fs_hz, auth_key=auth_key))
    decisions, sanitized, metrics = run_udp_loopback(
        fuzz_res.wire_items,
        guard=guard,
        transport=fuzz_res.transport,
        interval_ms=args.interval_ms,
    )
    return _print_and_save_summary(
        title="SOMYK CORE LIVE UDP LOOPBACK",
        args=args,
        samples_count=len(samples),
        fs_hz=fs_hz,
        input_sha256=input_sha256,
        fuzz_res=fuzz_res,
        decisions=decisions,
        sanitized=sanitized,
        metrics=metrics,
        samples=samples,
        auth_key=auth_key,
    )


def _cmd_verify(args: argparse.Namespace) -> int:
    ok, errors = verify_audit_report(args.report)
    if ok:
        print(f"PASS: Audit report verified intact ({args.report}).")
        return 0
    print(f"FAIL: Audit report verification failed ({args.report}):")
    for err in errors:
        print(f"  - {err}")
    return 1


def _cmd_sbom(args: argparse.Namespace) -> int:
    if args.format == "cyclonedx":
        sbom = build_cyclonedx_sbom(
            include_env=args.include_env,
            deterministic=args.deterministic,
        )
        default_out = "artifacts/sbom.cdx.json"
        spec_ver = CYCLONEDX_SPEC_VERSION
        count_summary = f"{len(sbom['components'])} components"
    else:
        sbom = build_spdx_sbom(
            include_env=args.include_env,
            deterministic=args.deterministic,
        )
        default_out = "artifacts/sbom.spdx.json"
        spec_ver = SPDX_VERSION
        count_summary = f"{len(sbom['packages'])} packages, {len(sbom['files'])} files"

    if args.output == "-":
        sys.stdout.write(serialize_sbom(sbom))
        return 0

    out_path, sha256_hex = write_sbom(sbom, args.output or default_out)
    print(f"=== SOMYK CORE SBOM EXPORT ===")
    print(f"Format    : {args.format} ({spec_ver})")
    print(f"Scope     : {'environment' if args.include_env else 'runtime (zero third-party deps)'}")
    print(f"Inventory : {count_summary}")
    print(f"SHA-256   : {sha256_hex}")
    print(f"Written   : {out_path}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.command == "run":
        return _cmd_run(args)
    if args.command == "stream":
        return _cmd_stream(args)
    if args.command == "verify":
        return _cmd_verify(args)
    if args.command == "sbom":
        return _cmd_sbom(args)
    parser.error(f"Unknown command {args.command!r}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
