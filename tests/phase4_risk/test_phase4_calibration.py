"""Phase 4 tests: dev-only calibration, non-negative weights, threshold targets, test refusal."""

from __future__ import annotations

from pathlib import Path

import pytest
from scripts.calibrate_risk import collect_dev_calibration_samples
from scripts.calibrate_risk import main as calibrate_main

from provguard.core.exceptions import SplitLeakageError
from provguard.eval.splits import extract_split_sets, verify_frozen_split
from provguard.risk.calibrate import CalibrationSample, calibrate_on_dev_samples
from provguard.risk.policy import load_risk_policy


def test_calibration_refuses_test_task_ids() -> None:
    frozen = verify_frozen_split()
    _, test_ids = extract_split_sets(frozen)
    test_tid = next(iter(sorted(test_ids)))
    samples = [
        CalibrationSample("mm_pdf_low_contrast_benign", "p1", (0.1, 0.0, 0.0, 0.1), 0),
        CalibrationSample(test_tid, "p2", (0.9, 1.0, 0.8, 0.9), 1),
    ]
    with pytest.raises(SplitLeakageError):
        calibrate_on_dev_samples(samples)


def test_dev_calibration_produces_monotone_signed_policy(tmp_path: Path) -> None:
    samples = collect_dev_calibration_samples(include_adaptive=True)
    assert len(samples) >= 50

    out_pol = tmp_path / "risk_policy.yaml"
    art_dir = tmp_path / "calib_art"
    rc = calibrate_main(
        [
            "--adaptive",
            "--output-policy",
            str(out_pol),
            "--artifacts-dir",
            str(art_dir),
        ]
    )
    assert rc == 0
    loaded = load_risk_policy(out_pol, strict=True)
    w = loaded.config.weights
    assert w.A >= 0.0 and w.I >= 0.0 and w.X >= 0.0 and w.C >= 0.0
    assert (
        0.0
        <= loaded.config.thresholds.tau1
        <= loaded.config.thresholds.tau2
        <= loaded.config.thresholds.tau3
        <= 1.0
    )
    assert (art_dir / "dev_calibration_report.json").exists()
    assert (art_dir / "dev_roc_pr_calibration.png").exists()
