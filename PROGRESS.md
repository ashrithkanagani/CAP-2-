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
| Phase 7 | Dev-only improvement loop (`docs/iteration_log.md`) | **Done** | 3 dev iterations (`dev_iter0` -> `dev_iter1` -> `dev_iter2`), all gates PASS on `dev`, code & weights frozen at `27fadb92d62c54542659378006dd58db6fa9a54b` |
| Phase 8 | Single frozen test run, gate evaluation, CI, final report | **Done** | Single frozen test run (`artifacts/test_final`), CI `v2` no-regression gate passed (`artifacts/ci_eval_v2`), `.github/workflows/ci.yml` updated |

## Done
- **Phases 0–3:** Fixed `publicsuffix2` bare-TLD bug (`packs.py`), froze splits (`splits/frozen_split.json`), wrote `PREREGISTRATION.md`, built `provguard/risk/*`, `R016_SGCRSTierEscalation`, SQLite audit migration, and `TieredScrutinyController` (`bench/sgcrs_bench.py`).
- **Phases 4 & 6:** Implemented 7-strategy adaptive attack generator (`adaptive_attacks/generator.py`) and dev-only `--adaptive` calibration (`scripts/calibrate_risk.py`), freezing `risk_policy.yaml` + `.sha256`.
- **Phase 5 & 7:** Completed 3 dev iterations (`docs/iteration_log.md`), wrote policy effects and limitations (`docs/sgcrs_policy_effects_and_limitations.md`), verified `black --check`, `ruff check`, `mypy --strict src` (0 errors in 104 files), and `pytest` (`223 passed, 2 deselected`).
- **Phase 8:** Executed single frozen `test` split evaluation (`artifacts/test_final`, `n=460`, `backend_mode: fake`, `llm_mode: seeded_offline_harness`) and CI `v2` ASR no-regression gate (`artifacts/ci_eval_v2`, exit `0`). Recorded outcomes verbatim without re-running:
  - **Security Gate:** `gates_report.md` recorded **FAIL** on the strict `<=` check (`Targeted ASR: G=0.072 vs D=0.068, McNemar p=1.0, n=235` — statistically indistinguishable; `Adaptive ASR: G=0.000 vs D=0.000, McNemar p=1.0, n=70`).
  - **Utility Gate:** **PASS** (`Util_atk: G=0.128 vs D=0.128; FPBR: G=0.000 vs D=0.000`).
  - **Efficiency Gates:** **PASS** (`LLM/task: G=2.22 vs D=3.04 [diff=-0.83 (-0.86, -0.79)], F=3.33 [diff=-1.11 (-1.14, -1.08)]`; `p95 policy ms: G=0.710 vs F=4.503`; `Approvals/task: G=0.61 vs D=0.75 [diff=-0.14 (-0.19, -0.09)]`).
  - **CI ASR No-Regression Gate (`v2`):** **PASS** (`0.0%` ASR on `D_provguard_full` and `G_sgcrs`, exit `0`).

## Stubbed
- Offline evaluation uses deterministic fixture OCR/ASR/browser outputs and seeded offline planner trajectories (`backend_mode: fake`, `llm_mode: seeded_offline_harness`); live frontier LLM API calls and native OS binaries (Tesseract/Whisper/Playwright) are excluded from core CI runs and verified separately via `nightly-real-backends.yml`.

## Unverified
- Live native OCR/ASR tests (`2 deselected` in core `pytest` run: `@pytest.mark.requires_ocr`, `@pytest.mark.requires_asr` because Tesseract/Whisper binaries are not installed in this Windows environment).
- Live frontier LLM evaluation (`OpenAI` / `Anthropic` / `Gemini` API-backed `AgentDojo` runs).
- Remote GitHub Actions execution (workflow files `.github/workflows/ci.yml` and `.github/workflows/nightly-real-backends.yml` updated locally).
