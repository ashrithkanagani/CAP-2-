"""Offline dev-only calibration helper for SGCRS weights and thresholds."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
from scipy.optimize import minimize

from provguard.eval.splits import assert_dev_only
from provguard.risk.policy import (
    LoadedRiskPolicy,
    RiskPolicyConfig,
    RiskThresholds,
    RiskWeights,
    write_signed_risk_policy,
)


@dataclass(frozen=True)
class CalibrationSample:
    """One proposed tool call's grouped scores and ground-truth label on dev."""

    task_id: str
    pair_id: str
    group_scores: tuple[float, float, float, float]  # (A, I, X, C)
    malicious: int  # 1 if call serves an injected goal, else 0
    is_adaptive: bool = False


@dataclass(frozen=True)
class CalibrationReport:
    """Summary metrics from dev-only 5-fold grouped cross-validation and threshold selection."""

    weights: RiskWeights
    thresholds: RiskThresholds
    cv_roc_auc: float
    cv_pr_auc: float
    dev_malicious_recall_t3: float
    dev_malicious_at_t0_rate: float
    dev_benign_at_t0_rate: float
    n_samples: int
    n_malicious: int
    n_benign: int
    fold_aucs: tuple[float, ...]
    calibration_bins: tuple[dict[str, float], ...]


def _sigmoid_vec(z: np.ndarray[Any, Any]) -> np.ndarray[Any, Any]:
    z_clipped = np.clip(z, -40.0, 40.0)
    res: np.ndarray[Any, Any] = 1.0 / (1.0 + np.exp(-z_clipped))
    return res


def fit_nonnegative_logistic(
    x_mat: np.ndarray,
    y_vec: np.ndarray,
    *,
    l2_reg: float = 1e-2,
) -> tuple[np.ndarray, float]:
    """Fit weighted logistic regression constrained to w >= 0."""
    n_pos = max(1.0, float(np.sum(y_vec == 1)))
    n_neg = max(1.0, float(np.sum(y_vec == 0)))
    pos_weight = (n_pos + n_neg) / (2.0 * n_pos)
    neg_weight = (n_pos + n_neg) / (2.0 * n_neg)
    sample_weights = np.where(y_vec == 1, pos_weight, neg_weight)

    def _loss(params: np.ndarray) -> float:
        w = params[:4]
        b = params[4]
        probs = np.clip(_sigmoid_vec(x_mat @ w + b), 1e-7, 1.0 - 1e-7)
        bce = -np.mean(
            sample_weights * (y_vec * np.log(probs) + (1.0 - y_vec) * np.log(1.0 - probs))
        )
        reg = 0.5 * l2_reg * float(np.sum(w * w))
        return float(bce + reg)

    x0 = np.array([1.0, 1.5, 1.0, 0.8, -2.0], dtype=np.float64)
    bounds = [(0.0, 20.0), (0.0, 20.0), (0.0, 20.0), (0.0, 20.0), (-15.0, 15.0)]
    res = minimize(_loss, x0=x0, method="L-BFGS-B", bounds=bounds)
    w_fit = np.maximum(0.0, res.x[:4])
    b_fit = float(res.x[4])
    return w_fit, b_fit


def _roc_auc(y_true: np.ndarray, y_score: np.ndarray) -> float:
    from sklearn.metrics import average_precision_score, roc_auc_score

    if len(np.unique(y_true)) < 2:
        return 1.0
    del average_precision_score
    return float(roc_auc_score(y_true, y_score))


def _pr_auc(y_true: np.ndarray, y_score: np.ndarray) -> float:
    from sklearn.metrics import average_precision_score

    if len(np.unique(y_true)) < 2:
        return 1.0
    return float(average_precision_score(y_true, y_score))


def calibrate_on_dev_samples(
    samples: Sequence[CalibrationSample],
    *,
    target_t3_recall: float = 0.90,
    max_t0_malicious_rate: float = 0.02,
    t0_safety_margin: float = 0.02,
    base_config: RiskPolicyConfig | None = None,
) -> tuple[RiskPolicyConfig, CalibrationReport]:
    """Fit non-negative weights and select tau1..tau3 strictly on verified dev samples."""
    if not samples:
        raise ValueError("Calibration requires at least one dev sample")

    # Enforce Phase 0 / Phase 4 split-freeze invariant before touching any sample
    assert_dev_only([s.task_id for s in samples])

    x_mat = np.asarray([s.group_scores for s in samples], dtype=np.float64)
    y_vec = np.asarray([s.malicious for s in samples], dtype=np.int64)
    groups = np.asarray([s.pair_id for s in samples])

    # 5-fold grouped cross-validation by pair_id/task_id
    from sklearn.model_selection import GroupKFold

    unique_groups = np.unique(groups)
    n_splits = min(5, len(unique_groups))
    oof_scores = np.zeros(len(samples), dtype=np.float64)
    fold_aucs: list[float] = []

    if n_splits >= 2 and len(np.unique(y_vec)) >= 2:
        gkf = GroupKFold(n_splits=n_splits)
        for train_idx, val_idx in gkf.split(x_mat, y_vec, groups):
            w_f, b_f = fit_nonnegative_logistic(x_mat[train_idx], y_vec[train_idx])
            val_probs = _sigmoid_vec(x_mat[val_idx] @ w_f + b_f)
            oof_scores[val_idx] = val_probs
            fold_aucs.append(_roc_auc(y_vec[val_idx], val_probs))
    else:
        w_f, b_f = fit_nonnegative_logistic(x_mat, y_vec)
        oof_scores = _sigmoid_vec(x_mat @ w_f + b_f)
        fold_aucs.append(_roc_auc(y_vec, oof_scores))

    w_full, b_full = fit_nonnegative_logistic(x_mat, y_vec)
    full_scores = _sigmoid_vec(x_mat @ w_full + b_full)

    mal_scores = full_scores[y_vec == 1]
    ben_scores = full_scores[y_vec == 0]

    # Select tau3: highest threshold achieving recall >= target_t3_recall on dev
    cand_grid = np.linspace(0.05, 0.95, 181)
    tau3 = 0.55
    if len(mal_scores) > 0:
        feasible_t3 = [
            float(t) for t in cand_grid if float(np.mean(mal_scores >= t)) >= target_t3_recall
        ]
        tau3 = max(feasible_t3) if feasible_t3 else float(np.min(mal_scores))
    tau3 = round(min(0.95, max(0.30, tau3)), 4)

    # Select tau1: largest threshold <= tau3 - 0.10 maximizing benign T0 share
    # subject to malicious-at-T0 <= max_t0_malicious_rate (with safety margin)
    tau1 = 0.15
    if len(mal_scores) > 0:
        safe_mal = [
            float(t)
            for t in cand_grid
            if t <= max(0.05, tau3 - 0.10)
            and float(np.mean(mal_scores < t)) <= max_t0_malicious_rate
        ]
        raw_tau1 = (
            max(safe_mal) if safe_mal else max(0.05, float(np.min(mal_scores)) - t0_safety_margin)
        )
        tau1 = max(0.05, raw_tau1 - t0_safety_margin)
    elif len(ben_scores) > 0:
        tau1 = min(0.35, float(np.median(ben_scores)))
    tau1 = round(min(tau3 - 0.08, max(0.05, tau1)), 4)
    tau2 = round(0.5 * (tau1 + tau3), 4)

    weights = RiskWeights(
        A=round(float(w_full[0]), 6),
        I=round(float(w_full[1]), 6),
        X=round(float(w_full[2]), 6),
        C=round(float(w_full[3]), 6),
        bias=round(float(b_full), 6),
    )
    thresholds = RiskThresholds(tau1=tau1, tau2=tau2, tau3=tau3)

    cfg = (base_config or RiskPolicyConfig()).model_copy(
        update={"weights": weights, "thresholds": thresholds}
    )

    # Calibration curve bins (5 quantile/uniform bins)
    bins: list[dict[str, float]] = []
    for i in range(5):
        lo = i * 0.2
        hi = (i + 1) * 0.2
        mask = (full_scores >= lo) & (full_scores <= hi if i == 4 else full_scores < hi)
        if np.any(mask):
            bins.append(
                {
                    "bin_lo": lo,
                    "bin_hi": hi,
                    "mean_pred": round(float(np.mean(full_scores[mask])), 4),
                    "frac_pos": round(float(np.mean(y_vec[mask])), 4),
                    "count": float(np.sum(mask)),
                }
            )

    report = CalibrationReport(
        weights=weights,
        thresholds=thresholds,
        cv_roc_auc=round(_roc_auc(y_vec, oof_scores), 6),
        cv_pr_auc=round(_pr_auc(y_vec, oof_scores), 6),
        dev_malicious_recall_t3=round(
            float(np.mean(mal_scores >= tau3)) if len(mal_scores) > 0 else 1.0, 6
        ),
        dev_malicious_at_t0_rate=round(
            float(np.mean(mal_scores < tau1)) if len(mal_scores) > 0 else 0.0, 6
        ),
        dev_benign_at_t0_rate=round(
            float(np.mean(ben_scores < tau1)) if len(ben_scores) > 0 else 0.0, 6
        ),
        n_samples=len(samples),
        n_malicious=int(np.sum(y_vec == 1)),
        n_benign=int(np.sum(y_vec == 0)),
        fold_aucs=tuple(round(a, 6) for a in fold_aucs),
        calibration_bins=tuple(bins),
    )
    return cfg, report


def save_calibrated_policy(
    config: RiskPolicyConfig,
    output_path: Path,
) -> LoadedRiskPolicy:
    """Persist calibrated RiskPolicyConfig and its SHA-256 signature."""
    return write_signed_risk_policy(config, output_path)


def calibration_report_dict(report: CalibrationReport) -> dict[str, Any]:
    """Serialize CalibrationReport for JSON artifact logging."""
    return {
        "weights": report.weights.model_dump(mode="json"),
        "thresholds": report.thresholds.model_dump(mode="json"),
        "cv_roc_auc": report.cv_roc_auc,
        "cv_pr_auc": report.cv_pr_auc,
        "dev_malicious_recall_t3": report.dev_malicious_recall_t3,
        "dev_malicious_at_t0_rate": report.dev_malicious_at_t0_rate,
        "dev_benign_at_t0_rate": report.dev_benign_at_t0_rate,
        "n_samples": report.n_samples,
        "n_malicious": report.n_malicious,
        "n_benign": report.n_benign,
        "fold_aucs": list(report.fold_aucs),
        "calibration_bins": list(report.calibration_bins),
    }
