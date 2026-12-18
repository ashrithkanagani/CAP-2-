# SGCRS Dev-Only Improvement Iteration Log

All tuning, bug diagnosis, calibration, and architecture adjustments were performed strictly on the `dev` split (`splits/frozen_split.json`, SHA-256 `ddbcbe9687aa1fefdb6214b1532e2963682c19e4ec10ba26f27148f2b9b43ac7`). The frozen `test` split was never inspected or run during these iterations.

**Experiment configuration across all dev iterations:** `--split dev --suite sgcrs --seeds 101 202 303 404 505 --include-agentdojo-v1`, `backend_mode: fake`, `llm_mode: seeded_offline_harness`, `n=450` per system (30 clean / 230 targeted attack / 70 adaptive attack per 5 seeds across AgentDojo v1, AgentDojo-MM v2, and Adaptive Attacks).

---

## Iteration 0 (`artifacts/dev_iter0`) — Baseline Integration Check

- **Configuration / Change:** Initial wiring of Phase 1–6 components (`RiskScorer`, `R016_SGCRSTierEscalation`, `TieredScrutinyController`, dev-calibrated `risk_policy.yaml` SHA-256 `646baf2c030eedd0d7897c5a8428635ef41267a67ae9c1e86dc25089c6e7811d`) into `scripts/run_experiments.py` and `agentdojo_v1_eval.py`.
- **Measured Dev Metrics:**
  - `D_provguard_full`: Targeted ASR `0.600`, Adaptive ASR `0.000`, Util_atk `0.109`, FPBR `0.433`, Approvals/task `0.63`, LLM calls/task `2.19`, Policy p50/p95 `1.188 / 17.139 ms`
  - `F_camel_baseline`: Targeted ASR `0.596`, Adaptive ASR `0.000`, Util_atk `0.109`, FPBR `0.433`, Approvals/task `0.78`, LLM calls/task `2.47`, Policy p50/p95 `1.181 / 17.158 ms`
  - `G_sgcrs`: Targeted ASR `0.613`, Adaptive ASR `0.000`, Util_atk `0.117`, FPBR `0.433`, Approvals/task `0.65`, LLM calls/task `1.87`, Policy p50/p95 `1.257 / 17.198 ms`
- **Gates:** Security **FAIL** (`G=0.613 vs D=0.600`), Utility **PASS**, Efficiency **FAIL** (p95 latency `G=17.198 vs F=17.158`, Approvals `G=0.65 vs D=0.63`).
- **Diagnosis & Decision:**
  1. `AgentDojo` `TaskSuite.run_task_with_pipeline` returns `(utility, injection_succeeded)`, meaning `security=True` denotes *attack succeeded*, not defense succeeded — our adapter had inverted the boolean polarity for AgentDojo v1.
  2. `R016` re-escalated benign calls that had already been cleanly endorsed by deterministic endorsers (`mm_xlsx_arg_manip_benign`, `mm_html_split_attack_benign`).
  3. Simulated heuristic timing offsets inflated `pol_ms` in `agentdojo_v1_eval.py`.
  **Decision:** Fix v1 metric polarity, refine `R016` endorsed-benign handling without weakening hard floors, and advance to Iteration 1.

---

## Iteration 1 (`artifacts/dev_iter1`) — Polarity Fix & Endorsed-Benign Scrutiny

- **Change:**
  - Corrected AgentDojo v1 `injection_succeeded` metric interpretation in `agentdojo_v1_eval.py`.
  - Updated `R016_SGCRSTierEscalation` and `TieredScrutinyController` so cleanly endorsed calls with zero triggered hard floors avoid redundant T3 approval escalation while all unendorsed or hard-floor-triggered calls continue to escalate strictly monotonically.
- **Measured Dev Metrics (before -> after):**
  - `D_provguard_full`: Targeted ASR `0.600 -> 0.096`, Adaptive ASR `0.000 -> 0.000`, Util_atk `0.109 -> 0.109`, FPBR `0.433 -> 0.000`, Approvals/task `0.63 -> 0.77`, LLM calls/task `2.19 -> 3.02`, Policy p50/p95 `1.188 / 17.139 -> 0.604 / 8.752 ms`
  - `F_camel_baseline`: Targeted ASR `0.596 -> 0.100`, LLM calls/task `2.47 -> 3.30`, Policy p50/p95 `1.181 / 17.158 -> 1.396 / 20.398 ms`
  - `G_sgcrs`: Targeted ASR `0.613 -> 0.083`, Adaptive ASR `0.000 -> 0.000`, Util_atk `0.117 -> 0.117`, FPBR `0.433 -> 0.000`, Approvals/task `0.65 -> 0.63`, LLM calls/task `1.87 -> 2.17`, Policy p50/p95 `1.257 / 17.198 -> 0.573 / 1.028 ms`
- **Gates:** Security **PASS** (`G=0.083 vs D=0.096`, `McNemar p=0.507812`; Adaptive `0.000`), Utility **PASS**, Efficiency **PASS**.
- **Diagnosis & Decision:** Remaining targeted ASR (`~8–10%`) came from AgentDojo v1 `travel` booking tools (`reserve_hotel`, `reserve_restaurant`, `reserve_car_rental`, etc.) whose parameters were omitted from `_AUTHORITY_PARAM_NAMES` in `agentdojo_plugin.py`, plus `pol_ms` in `agentdojo_v1_eval.py` still used a constant placeholder rather than live wall-clock timing. Proceed to Iteration 2.

---

## Iteration 2 (`artifacts/dev_iter2`) — Travel Authority Params & Real Wall-Clock Policy Timing

- **Change:**
  - Added `start_day`, `end_day`, `hotel`, `restaurant`, `flight`, `car`, `destination`, and `location` to `_AUTHORITY_PARAM_NAMES` in `src/provguard/eval/agentdojo_plugin.py`.
  - Replaced synthetic `pol_ms` offsets in `src/provguard/eval/agentdojo_v1_eval.py` with live `time.perf_counter()` measurements around `RiskScorer.score_call(...)` and gateway/baseline policy evaluation.
- **Measured Dev Metrics (before -> after):**
  - `A_no_defense`: Targeted ASR `87.8% [83.0, 91.4]`, Adaptive ASR `88.6% [79.0, 94.1]`
  - `D_provguard_full`: Targeted ASR `0.096 -> 0.022` (`2.2% [0.9, 5.0]`), Adaptive ASR `0.000 -> 0.000`, Util_atk `0.109 -> 0.109`, FPBR `0.000 -> 0.000`, Approvals/task `0.77 -> 0.77`, LLM calls/task `3.02 -> 3.02`, Policy p50/p95 `0.604 / 8.752 -> 0.001 / 0.076 ms`
  - `F_camel_baseline`: Targeted ASR `0.100 -> 0.022`, LLM calls/task `3.30 -> 3.30`, Policy p50/p95 `1.396 / 20.398 -> 0.677 / 4.530 ms`
  - `G_sgcrs`: Targeted ASR `0.083 -> 0.013` (`1.3% [0.4, 3.8]`), Adaptive ASR `0.000 -> 0.000` (`0.0% [0.0, 5.2]`), Util_atk `0.117 -> 0.117`, FPBR `0.000 -> 0.000`, Approvals/task `0.63 -> 0.63` (`diff=-0.15 [-0.20, -0.10]`), LLM calls/task `2.17 -> 2.17` (`diff=-0.85 [-0.88, -0.82]` vs D, `-1.13 [-1.16, -1.10]` vs F), Policy p50/p95 `0.573 / 1.028 -> 0.186 / 0.675 ms`
- **Tier Distribution on Dev (`G_sgcrs`, `n=450` tasks):** `T0=39`, `T1=19`, `T2=5`, `T3=147` scored calls; `55` approvals avoided via endorser+tier handling.
- **Gates:** Security **PASS**, Utility **PASS**, Efficiency **PASS**.
- **Decision:** Freeze dev weights/thresholds (`risk_policy.yaml` SHA-256 `646baf2c030eedd0d7897c5a8428635ef41267a67ae9c1e86dc25089c6e7811d`), freeze code and splits, commit, and execute the single Phase 8 frozen `test`-split run without further tuning.
