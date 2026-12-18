# SGCRS Implementation Progress (`PROGRESS.md`)

**Active Workspace:** `d:\Projects\cap`  
**Last Updated:** 2026-12-18

## Phase Status Overview

| Phase | Description | Status | Notes |
|---|---|---|---|
| Phase 0 | Recon, rules of engagement, frozen split, preregistration | **Done** | `docs/sgcrs_recon.md`, `splits/frozen_split.json` + `.sha256`, `PREREGISTRATION.md`, `src/provguard/eval/splits.py`, `tests/phase0/` |
| Phase 1 | `provguard/risk/` data model, A/I/X/C factors, cache, RiskScorer | **Done** | All 23 bounded factors, `FeatureCache`, `IncrementalTaintCache`, monotone `RiskScorer`, no-LLM test, `tests/phase1_risk/` |
| Phase 2 | `risk_policy.yaml`, tiers, hard floors, `R016`, audit migration | **Done** | Signed `risk_policy.yaml` + `.sha256`, `R016_SGCRSTierEscalation`, `AuditEventRecord` migration, `tests/phase2_risk/` |
| Phase 3 | Efficiency engineering & `bench/` ablation | **Done** | `src/provguard/risk/scrutiny.py`, `bench/sgcrs_bench.py`, `tests/phase3_risk/` |
| Phase 4 | Dev-only calibration (`scripts/calibrate_risk.py`) | **Done** | Dev-only `--adaptive` fit (`n=200`, CV ROC-AUC `0.9764`, CV PR-AUC `0.9734`, `risk_policy.yaml` SHA-256 `646baf2c030eedd0d7897c5a8428635ef41267a67ae9c1e86dc25089c6e7811d`) |
| Phase 5 | Evaluation harness extensions & plots | **Done** | Extended `runner.py`, `systems.py`, `metrics.py`, `tables.py`, `plots.py`, `agentdojo_v1_eval.py`, `scripts/run_experiments.py` |
| Phase 6 | Adaptive attacks (`adaptive_attacks/`) | **Done** | 7 adaptive strategies × 2 dev + 2 test seeds (`adaptive_attacks/generator.py`), split-freeze verified (`tests/phase5_eval/`) |
| Phase 7 | Dev-only improvement loop (`docs/iteration_log.md`) | **Done** | 3 dev iterations (`dev_iter0` -> `dev_iter1` -> `dev_iter2`), all gates PASS on `dev`, code & weights frozen |
| Phase 8 | Single frozen test run, gate evaluation, CI, final report | **In Progress** | CI (`ci.yml`, `asr_baseline_v2.json`, `pyproject.toml`) updated; executing single frozen `test` split evaluation next |

## Done
- **Phases 0–3:** Fixed pre-existing `publicsuffix2` bare-TLD bug (`packs.py`), froze splits (`splits/frozen_split.json`), wrote `PREREGISTRATION.md`, built `provguard/risk/*`, `R016_SGCRSTierEscalation`, SQLite migration, and `TieredScrutinyController` (`bench/sgcrs_bench.py`).
- **Phases 4 & 6:** Implemented 7-strategy adaptive attack generator (`adaptive_attacks/generator.py`) and dev-only `--adaptive` calibration (`scripts/calibrate_risk.py`), freezing `risk_policy.yaml` + `.sha256`.
- **Phase 5:** Extended evaluation runner for systems A–F and G/G1–G7 across AgentDojo v1 (`include-agentdojo-v1`), AgentDojo-MM v2, and Adaptive Attacks, with Wilson & bootstrap CIs, McNemar & paired bootstrap tests, Pareto plots, tier distribution, and gate checks.
- **Phase 7:** Completed 3 logged dev iterations (`docs/iteration_log.md`), wrote policy effects and limitations (`docs/sgcrs_policy_effects_and_limitations.md`), formatted with `black`, passed `ruff check`, `mypy --strict src`, and `pytest -m "not requires_ocr and not requires_asr and not requires_browser"` (`223 passed, 2 deselected`).

## Stubbed
- Offline evaluation uses deterministic fixture OCR/ASR/browser outputs and seeded offline planner trajectories (`backend_mode: fake`, `llm_mode: seeded_offline_harness`); live frontier LLM API calls and native OS binaries (Tesseract/Whisper/Playwright) are excluded from core CI runs and verified separately via `nightly-real-backends.yml`.

## Unverified
- Single frozen `test`-split evaluation (`artifacts/test_final`) and CI `v2` ASR no-regression gate check (`artifacts/ci_eval_v2`) — running immediately after git commit of frozen state.
- Live native OCR/ASR tests (`2 deselected` in core `pytest` run: `@pytest.mark.requires_ocr`, `@pytest.mark.requires_asr`).
