"""Shared pytest fixtures for Somyk Core test suite."""
from __future__ import annotations

import math
from pathlib import Path

import pytest

from somyk.protocol import Sample, load_csv_samples

REPO_ROOT = Path(__file__).resolve().parent.parent
ECG_SAMPLE_PATH = REPO_ROOT / "samples" / "ecg_sample.csv"


@pytest.fixture(scope="session")
def sample_csv_path() -> Path:
    return ECG_SAMPLE_PATH


@pytest.fixture(scope="session")
def mit_bih_data() -> tuple[list[Sample], float, str]:
    return load_csv_samples(ECG_SAMPLE_PATH)


@pytest.fixture(scope="session")
def clean_synthetic_samples() -> list[Sample]:
    """Deterministic 720-sample (2.0 s @ 360 Hz) synthetic QRS-like telemetry."""
    fs_hz = 360.0
    n = 720
    samples: list[Sample] = []
    for i in range(n):
        t = i / fs_hz
        beat_phase = (t % 0.8) / 0.8
        qrs = 0.85 * math.exp(-((beat_phase - 0.25) / 0.028) ** 2)
        s_wave = -0.22 * math.exp(-((beat_phase - 0.30) / 0.022) ** 2)
        t_wave = 0.20 * math.exp(-((beat_phase - 0.55) / 0.065) ** 2)
        mod = 0.03 * math.sin(2.0 * math.pi * 0.65 * t)
        samples.append(Sample(seq=i, time_s=round(t, 6), ecg_mV=round(qrs + s_wave + t_wave + mod, 5)))
    return samples
