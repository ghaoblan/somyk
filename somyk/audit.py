"""Tamper-evident hash-chained audit logging and JSON/Markdown verification reports."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from somyk.evaluation import DetectionEvaluation, clean_region_summary, evaluate_detection, scenario_metrics
from somyk.fuzzer import FaultSpan, InjectionEvent, compute_fault_spans
from somyk.guard import GuardDecision, GuardFlag, GuardMetrics
from somyk.protocol import Sample, samples_to_csv_lines, serialize_csv_stream, sha256_bytes

GENESIS_HASH = "0" * 64
SCHEMA_VERSION = "1.2.0"

# Scenario -> (layer, required_guard_flags, regulatory_reference)
SCENARIO_SPEC: dict[str, tuple[str, tuple[str, ...], str]] = {
    "powerline_interference": (
        "signal",
        (GuardFlag.POWERLINE_INTERFERENCE.value,),
        "ISO 14971",
    ),
    "baseline_wander": (
        "signal",
        (GuardFlag.BASELINE_WANDER.value,),
        "ISO 14971",
    ),
    "lead_off": (
        "signal",
        (GuardFlag.LEAD_OFF_FLATLINE.value, GuardFlag.LEAD_OFF_SATURATION.value),
        "ISO 14971",
    ),
    "window_replay": (
        "signal/protocol",
        (GuardFlag.WINDOW_REPLAY.value, GuardFlag.PROTOCOL_REPLAY_OR_DUP_SEQ.value),
        "FDA 524B",
    ),
    "csv_injection": (
        "protocol",
        (GuardFlag.CSV_INJECTION.value,),
        "FDA 524B",
    ),
    "nan_inf": (
        "protocol",
        (GuardFlag.NAN_INF_VALUE.value,),
        "ISO 14971",
    ),
    "truncated_frame": (
        "protocol",
        (GuardFlag.TRUNCATED_FRAME.value,),
        "FDA 524B / ISO 14971",
    ),
    "out_of_order_timestamp": (
        "protocol",
        (GuardFlag.OUT_OF_ORDER_TIMESTAMP.value,),
        "FDA 524B",
    ),
    "mac_spoof": (
        "crypto/protocol",
        (GuardFlag.MAC_MISMATCH.value, GuardFlag.DOWNGRADE_UNAUTHENTICATED.value),
        "FDA 524B",
    ),
    "packet_drop_burst": (
        "protocol",
        (GuardFlag.PACKET_DROP_GAP.value,),
        "ISO 14971",
    ),
}


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize obj into deterministic canonical JSON bytes for SHA-256 hashing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _extract_flag_records(audit_chain: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """Extract canonical compact flag records from audit_chain entries."""
    records: list[dict[str, Any]] = []
    for entry in audit_chain:
        flags = entry.get("flags", [])
        accepted = entry.get("accepted", True)
        if flags or not accepted:
            records.append(
                {
                    "frame_index": entry.get("frame_index"),
                    "seq": entry.get("seq"),
                    "accepted": accepted,
                    "flags": list(flags),
                }
            )
    return records


def build_audit_chain(
    decisions: Sequence[GuardDecision],
    include_all: bool = False,
) -> tuple[list[dict[str, Any]], str]:
    """Build a SHA-256 hash-chained audit trail over guard decisions."""
    chain: list[dict[str, Any]] = []
    prev_hash = GENESIS_HASH

    for dec in decisions:
        if not include_all and dec.accepted and not dec.flags:
            continue
        body: dict[str, Any] = {
            "idx": len(chain),
            "frame_index": dec.frame_index,
            "seq": dec.seq,
            "time_s": round(dec.time_s, 6) if dec.time_s is not None else None,
            "accepted": dec.accepted,
            "flags": list(dec.flags),
            "detail": dec.detail,
            "prev_hash": prev_hash,
        }
        entry_hash = sha256_bytes(canonical_json_bytes(body))
        entry = dict(body)
        entry["entry_hash"] = entry_hash
        chain.append(entry)
        prev_hash = entry_hash

    return chain, prev_hash


def _build_scenario_verification(
    scenarios: Sequence[str],
    flag_counts: dict[str, int],
    evaluation: DetectionEvaluation,
) -> list[dict[str, Any]]:
    """Evaluate per-scenario detection strictly against ground-truth fault spans.

    ``status`` is ``DETECTED`` only if every injected span of the scenario was flagged
    with an expected flag inside its own interval (``PARTIAL`` if some were,
    ``MISSED`` if none). ``observed_counts`` keeps the legacy stream-global flag counts
    for reference only.
    """
    metrics = scenario_metrics([evaluation], scenarios)
    rows: list[dict[str, Any]] = []
    for sc in scenarios:
        layer, required_flags, standard = SCENARIO_SPEC.get(sc, ("unknown", (), "N/A"))
        observed = {flag: flag_counts.get(flag, 0) for flag in required_flags}
        m = metrics[sc]
        tp, fn = int(m["tp"]), int(m["fn"])  # type: ignore[arg-type]
        if tp > 0 and fn == 0:
            status = "DETECTED"
        elif tp > 0:
            status = "PARTIAL"
        else:
            status = "MISSED"
        rows.append(
            {
                "scenario": sc,
                "layer": layer,
                "required_flags": list(required_flags),
                "observed_counts": observed,
                "status": status,
                "standard_ref": standard,
                "spans": m["spans"],
                "tp": m["tp"],
                "fp": m["fp"],
                "fn": m["fn"],
                "precision": m["precision"],
                "recall": m["recall"],
                "f1": m["f1"],
                "latency_samples_p50": m["latency_samples_p50"],
                "latency_samples_max": m["latency_samples_max"],
                "latency_ms_p50": m["latency_ms_p50"],
            }
        )
    return rows


def build_audit_report(
    *,
    input_path: str,
    input_sha256: str,
    mutated_stream_sha256: str,
    transport: str,
    seed: int,
    fs_hz: float,
    scenarios: Sequence[str],
    sample_count: int,
    events: Sequence[InjectionEvent],
    decisions: Sequence[GuardDecision],
    sanitized_samples: Sequence[Sample],
    metrics: GuardMetrics,
    include_all_decisions: bool = False,
    clinical_impact: dict[str, Any] | None = None,
    fault_spans: Sequence[FaultSpan] | None = None,
    samples_per_frame: int = 10,
    tolerance_s: float = 1.0,
) -> dict[str, Any]:
    """Assemble and cryptographically seal a full Somyk verification audit report.

    Scenario verification is scored per ground-truth fault span (see
    :mod:`somyk.evaluation`). If ``fault_spans`` is omitted they are derived from
    ``events`` and the wire stream length (``len(decisions)``).
    """
    if fault_spans is None:
        fault_spans = compute_fault_spans(
            events,
            n_wire=len(decisions),
            transport=transport,
            fs_hz=fs_hz,
            samples_per_frame=samples_per_frame,
        )
    evaluation = evaluate_detection(
        fault_spans,
        decisions,
        fs_hz=fs_hz,
        transport=transport,
        samples_per_frame=samples_per_frame,
        tolerance_s=tolerance_s,
    )
    sanitized_bytes = (
        serialize_csv_stream(samples_to_csv_lines(sanitized_samples))
        if sanitized_samples
        else b""
    )
    sanitized_stream_sha256 = sha256_bytes(sanitized_bytes)

    audit_chain, chain_head_sha256 = build_audit_chain(
        decisions, include_all=include_all_decisions
    )
    flag_records = _extract_flag_records(audit_chain)
    guard_flags_sha256 = sha256_bytes(canonical_json_bytes(flag_records))

    metrics_dict = metrics.to_dict()
    scenario_rows = _build_scenario_verification(scenarios, metrics.flag_counts, evaluation)
    clean_summary = clean_region_summary([evaluation])

    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "engine": "somyk-core",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "run_config": {
            "input_path": input_path,
            "transport": transport,
            "seed": seed,
            "fs_hz": fs_hz,
            "scenarios": list(scenarios),
            "sample_count": sample_count,
        },
        "digests": {
            "input_sha256": input_sha256,
            "mutated_stream_sha256": mutated_stream_sha256,
            "sanitized_stream_sha256": sanitized_stream_sha256,
            "guard_flags_sha256": guard_flags_sha256,
            "chain_head_sha256": chain_head_sha256,
        },
        "metrics": metrics_dict,
        "scenario_verification": scenario_rows,
        "event_evaluation": {
            "method": (
                "per-span TP/FN on expected flags within each ground-truth fault interval "
                f"(signal spans +{tolerance_s:g} s tolerance); FP = alarm episodes of a "
                "scenario's expected flags outside all fault spans"
            ),
            "tolerance_s": tolerance_s,
            "clean_region": clean_summary,
            "span_scores": [s.to_dict() for s in evaluation.spans],
        },
        "fault_spans": [sp.to_dict() for sp in fault_spans],
        "injection_manifest": [ev.to_dict() for ev in events],
        "audit_chain": audit_chain,
    }
    if clinical_impact is not None:
        report["clinical_impact"] = clinical_impact
    report["report_seal_sha256"] = sha256_bytes(canonical_json_bytes(report))
    return report


def verify_audit_report(report: dict[str, Any] | str | Path) -> tuple[bool, list[str]]:
    """Verify report seal SHA-256, guard_flags_sha256, and hash-chain continuity."""
    if isinstance(report, (str, Path)):
        try:
            data = json.loads(Path(report).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return False, [f"Failed to load audit report JSON: {exc}"]
    else:
        data = report

    if not isinstance(data, dict):
        return False, ["Audit report root must be a JSON object."]

    errors: list[str] = []
    digests = data.get("digests")
    chain = data.get("audit_chain")
    seal = data.get("report_seal_sha256")

    if not isinstance(digests, dict):
        errors.append("Missing or invalid 'digests' object.")
    if not isinstance(chain, list):
        errors.append("Missing or invalid 'audit_chain' list.")
    if not isinstance(seal, str) or len(seal) != 64:
        errors.append("Missing or invalid 'report_seal_sha256'.")

    if errors:
        return False, errors

    # 1. Verify global report seal
    unsigned_payload = {k: v for k, v in data.items() if k != "report_seal_sha256"}
    expected_seal = sha256_bytes(canonical_json_bytes(unsigned_payload))
    if seal != expected_seal:
        errors.append(
            f"Report seal mismatch: expected {expected_seal}, found {seal}."
        )

    # 2. Verify guard flags digest against audit_chain records
    flag_records = _extract_flag_records(chain)
    expected_flags_sha = sha256_bytes(canonical_json_bytes(flag_records))
    actual_flags_sha = digests.get("guard_flags_sha256")
    if actual_flags_sha != expected_flags_sha:
        errors.append(
            f"guard_flags_sha256 mismatch: expected {expected_flags_sha}, found {actual_flags_sha}."
        )

    # 3. Verify hash-chained audit entries from GENESIS_HASH
    prev = GENESIS_HASH
    for expected_idx, entry in enumerate(chain):
        if not isinstance(entry, dict):
            errors.append(f"Chain entry {expected_idx} is not an object.")
            break
        if entry.get("idx") != expected_idx:
            errors.append(
                f"Chain index mismatch at position {expected_idx}: found {entry.get('idx')!r}."
            )
            break
        if entry.get("prev_hash") != prev:
            errors.append(
                f"Broken prev_hash link at idx {expected_idx}: expected {prev}, found {entry.get('prev_hash')!r}."
            )
            break
        body = {k: v for k, v in entry.items() if k != "entry_hash"}
        expected_entry_hash = sha256_bytes(canonical_json_bytes(body))
        actual_entry_hash = entry.get("entry_hash")
        if actual_entry_hash != expected_entry_hash:
            errors.append(
                f"Entry hash mismatch at idx {expected_idx}: expected {expected_entry_hash}, found {actual_entry_hash!r}."
            )
            break
        prev = expected_entry_hash

    actual_head = digests.get("chain_head_sha256")
    if not errors and actual_head != prev:
        errors.append(
            f"chain_head_sha256 mismatch: expected {prev}, found {actual_head}."
        )

    return len(errors) == 0, errors


def render_markdown_report(report: dict[str, Any]) -> str:
    """Render a concise Markdown engineering & regulatory audit report."""
    cfg = report["run_config"]
    digests = report["digests"]
    metrics = report["metrics"]
    lat = metrics["latency_us"]
    scenarios = report["scenario_verification"]
    manifest = report["injection_manifest"]
    chain = report["audit_chain"]

    detected_n = sum(1 for row in scenarios if row["status"] == "DETECTED")
    lines = [
        "# Somyk Integrity Verification Audit Report",
        "",
        f"- **Generated (UTC):** `{report['generated_at_utc']}`",
        f"- **Schema / Engine:** `{report['schema_version']}` / `{report['engine']}`",
        f"- **Input Stream:** `{cfg['input_path']}` ({cfg['sample_count']} samples @ {cfg['fs_hz']} Hz)",
        f"- **Transport / Seed:** `{cfg['transport'].upper()}` / `seed={cfg['seed']}`",
        f"- **Scenario Detection Rate:** `{detected_n}/{len(scenarios)}`",
        "",
        "## Cryptographic Digests (SHA-256)",
        "",
        "| Artifact | SHA-256 |",
        "| :--- | :--- |",
        f"| Input Stream | `{digests['input_sha256']}` |",
        f"| Mutated Stream | `{digests['mutated_stream_sha256']}` |",
        f"| Sanitized Stream | `{digests['sanitized_stream_sha256']}` |",
        f"| Guard Flag Records | `{digests['guard_flags_sha256']}` |",
        f"| Audit Chain Head | `{digests['chain_head_sha256']}` |",
        f"| Report Seal | `{report['report_seal_sha256']}` |",
        "",
        "## Stream Guard Summary & Latency",
        "",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| Total Wire Items | {metrics['total_items']} |",
        f"| Accepted Items | {metrics['accepted_items']} |",
        f"| Rejected Items | {metrics['rejected_items']} |",
        f"| Flagged Items | {metrics['flagged_items']} |",
        f"| Emitted Clean Samples | {metrics['emitted_samples']} |",
        f"| Latency Min / Mean (us) | {lat['min']:.2f} / {lat['mean']:.2f} |",
        f"| Latency P50 / P95 / P99 (us) | {lat['p50']:.2f} / {lat['p95']:.2f} / {lat['p99']:.2f} |",
        f"| Latency Max (us) | {lat['max']:.2f} |",
        "",
        "## Scenario Verification Matrix (event-level, FDA 524B / ISO 14971 mapping)",
        "",
        "Each injected fault is scored inside its own ground-truth interval; FP counts alarm",
        "episodes of the scenario's flags outside every fault span. Standard references are",
        "indicative engineering mappings, not a regulatory determination.",
        "",
        "| Scenario | Layer | Required Flags | TP | FP | FN | Precision | Recall | F1 | Latency P50 (samples / ms) | Standard | Status |",
        "| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- | :--- |",
    ]

    def _fmt(v: Any) -> str:
        return "n/a" if v is None else (f"{v:.3f}" if isinstance(v, float) else str(v))

    for row in scenarios:
        req = ", ".join(f"`{f}`" for f in row["required_flags"])
        lat = (
            "n/a"
            if row.get("latency_samples_p50") is None
            else f"{row['latency_samples_p50']} / {row['latency_ms_p50']:.1f}"
        )
        lines.append(
            f"| `{row['scenario']}` | {row['layer']} | {req} | {row.get('tp', 'n/a')} | "
            f"{row.get('fp', 'n/a')} | {row.get('fn', 'n/a')} | {_fmt(row.get('precision'))} | "
            f"{_fmt(row.get('recall'))} | {_fmt(row.get('f1'))} | {lat} | {row['standard_ref']} | "
            f"**{row['status']}** |"
        )

    ev_eval = report.get("event_evaluation")
    if isinstance(ev_eval, dict):
        clean = ev_eval["clean_region"]
        lines.extend(
            [
                "",
                "## Clean-Region False Alarms",
                "",
                "| Metric | Value |",
                "| :--- | :--- |",
                f"| Clean wire items (outside fault spans) | {clean['items']} |",
                f"| Flagged / rejected clean items | {clean['flagged_items']} / {clean['rejected_items']} |",
                f"| Collateral rejections right after protocol attacks | {clean['collateral_rejected_items']} |",
                f"| FP alarm episodes by flag | {clean['fp_episodes'] or 'none'} |",
            ]
        )

    spans = report.get("fault_spans")
    if isinstance(spans, list) and spans:
        lines.extend(
            [
                "",
                "## Ground-Truth Fault Spans",
                "",
                "| Scenario | Layer | Samples | Time (s) | Wire Items |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for sp in spans:
            lines.append(
                f"| `{sp['scenario']}` | {sp['layer']} | `[{sp['start_sample']}:{sp['end_sample']})` | "
                f"`[{sp['start_time_s']:.3f}, {sp['end_time_s']:.3f})` | `[{sp['wire_start']}:{sp['wire_end']})` |"
            )

    lines.extend(
        [
            "",
            "## Guard Flag Counts",
            "",
            "| Flag | Count |",
            "| :--- | :--- |",
        ]
    )
    if metrics["flag_counts"]:
        for flag, count in metrics["flag_counts"].items():
            lines.append(f"| `{flag}` | {count} |")
    else:
        lines.append("| *(none)* | 0 |")

    lines.extend(
        [
            "",
            "## Fault & Attack Injection Manifest",
            "",
            "| Scenario | Layer | Wire/Sample Span | Count | Detail |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for ev in manifest:
        lines.append(
            f"| `{ev['scenario']}` | {ev['layer']} | `[{ev['start_index']}:{ev['end_index']})` | {ev['count']} | {ev['detail']} |"
        )

    clinical = report.get("clinical_impact")
    if isinstance(clinical, dict):
        lines.extend(
            [
                "",
                "## Clinical Downstream Impact (Pan-Tompkins HR: Before vs After Guard)",
                "",
                "| Pipeline Stage | Detected Beats | Estimated HR (bpm) | Abs Error vs Clean (bpm) | Parse Errors / Blocked |",
                "| :--- | :---: | :---: | :---: | :---: |",
                f"| Clean Baseline | {clinical['baseline_beats']} | {clinical['baseline_hr_bpm']:.2f} | 0.00 | 0 |",
                f"| Unprotected Consumer | {clinical['unprotected_beats']} | {clinical['unprotected_hr_bpm']:.2f} | {clinical['unprotected_hr_error_bpm']:.2f} | {clinical['unprotected_parse_errors']} parse errors |",
                f"| **Somyk Guarded Consumer** | **{clinical['guarded_beats']}** | **{clinical['guarded_hr_bpm']:.2f}** | **{clinical['guarded_hr_error_bpm']:.2f}** | **{clinical['corrupt_items_blocked']} items quarantined** |",
            ]
        )

    lines.extend(
        [
            "",
            "## Tamper-Evident Audit Chain",
            "",
            f"- **Genesis Hash:** `{GENESIS_HASH}`",
            f"- **Chained Events:** `{len(chain)}`",
            f"- **Head Hash:** `{digests['chain_head_sha256']}`",
            "",
        ]
    )
    return "\n".join(lines)


def write_audit_artifacts(
    report: dict[str, Any],
    out_dir: str | Path,
) -> tuple[Path, Path]:
    """Write audit_report.json and audit_report.md to out_dir."""
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    json_path = out_path / "audit_report.json"
    md_path = out_path / "audit_report.md"

    json_path.write_text(
        json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True) + "\n",
        encoding="utf-8",
    )
    md_path.write_text(render_markdown_report(report), encoding="utf-8")
    return json_path, md_path
