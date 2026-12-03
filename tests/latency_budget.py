"""Shared wall-clock latency budgets for the test suite.

Default ``pytest`` runs (CI, shared or loaded CPUs) only enforce a generous sanity bound
that catches pathological regressions (e.g. accidental O(n^2) work per item) without
failing because of scheduler noise. The strict sub-millisecond contract lives in
``tests/test_perf_strict.py`` and runs only when ``SOMYK_STRICT_PERF=1``; exact measured
P50/P95/P99 figures are published in ``benchmarks/BENCHMARK_REPORT.md``.
"""
from __future__ import annotations

import os

from somyk.guard import GuardMetrics

LATENCY_SANITY_US = 10_000.0
LATENCY_STRICT_US = 1_000.0
STRICT_PERF_ENABLED = os.environ.get("SOMYK_STRICT_PERF") == "1"


def assert_latency_sane(metrics: GuardMetrics) -> None:
    """Per-item P50/P99 must stay under the generous sanity bound."""
    assert metrics.latency_us_p50 < LATENCY_SANITY_US, metrics.latency_us_p50
    assert metrics.latency_us_p99 < LATENCY_SANITY_US, metrics.latency_us_p99
