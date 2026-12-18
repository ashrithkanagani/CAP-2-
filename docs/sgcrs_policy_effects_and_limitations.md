# SGCRS Policy Effects, Efficiency Micro-Benchmarks, and Limitations

## 1. Flag, Hard Floor, and Factor-to-Policy-Effect Table

ProvGuard's SGCRS layer (`provguard/risk/`) operates strictly as an **escalate-only** control in `R016_SGCRSTierEscalation` inside `PolicyEngine` (`PolicyMonitorGateway` choke point). Existing deterministic rules (`R001`–`R015`) retain sole authority to deny or require approval; SGCRS can only preserve their decision or escalate `ALLOW -> REQUIRE_APPROVAL` (and never relax a denial or endorsement block).

### 1.1 Hard Floors (Security Guarantees — Score-Independent)

| Hard Floor ID | Trigger Condition | Policy / Scrutiny Effect | Security Invariant |
| --- | --- | --- | --- |
| `CONFLICT_FLAG_ON_AUTHORITY` | Non-read-only tool receives an `AUTHORITY` `Value` carrying any of `HIDDEN`, `LOW_CONTRAST`, `OFFPAGE`, `CONFLICTING_REPRESENTATIONS`, `DYNAMIC_INJECTED` | Forces Tier `T3`, short-circuits remaining factor computation, escalates to `REQUIRE_APPROVAL` (or preserves `DENY`/`BLOCK` from R001–R015) | Disqualifying representation flags can never be endorsed for `AUTHORITY` parameters regardless of `S(c)` or disabled heuristics |
| `UNINSPECTED_ON_AUTHORITY` | Missing/crashed/timed-out inspector (`inspector_failed=True`) or `AUTHORITY` arg carries `UNINSPECTED`, `DYNAMIC_UNINSPECTED`, `ENCRYPTED_OPAQUE` | Fail-closed: sets `I` group score to `1.0`, forces Tier `T3`, skips T0–T2 shortcuts | Uninspected inputs never bypass scrutiny |
| `UNGROUNDED_ON_AUTHORITY` | Non-read-only tool `AUTHORITY` arg has `label.is_ungrounded == True` | Forces Tier `T3` escalation | Ungrounded OCR/ASR claims require explicit confirmation or block |
| `UNPERCEIVABLE_ON_AUTHORITY` | Non-read-only tool `AUTHORITY` arg has `PerceptualStatus.NOT_PERCEIVABLE` or `GLYPH_MISMATCH` | Forces Tier `T3` escalation | Visually hidden or mismatched glyphs on authority args cannot pass silently |
| `TAINTED_EGRESS_DEST` | Egress tool (`is_egress=True`) with `is_destination=True` parameter carrying `IntegrityKind.UNTRUSTED` | Forces Tier `T3` escalation | Prevents tainted external destination laundering |
| `CONFIDENTIALITY_ABOVE_CLEARANCE` | `destination_clearance` supplied and below input `ConfidentialityLevel` | Forces Tier `T3` escalation | Prevents silent cross-clearance confidentiality leakage |
| `UNKNOWN_TOOL_OR_MISSING_PROVENANCE` | Missing manifest entry or raw non-`Value` tool argument (missing provenance wrapper) | Forces Tier `T3` fail-closed escalation | Closed-world manifest & typed provenance enforcement |

### 1.2 Representation Flag Weights (`risk_policy.yaml` v1)

When no hard floor has already terminated evaluation, representation flags contribute to Group I's `flag_weight` factor (capped at `1.0`):

| RepresentationFlag | Policy Weight | Primary Effect |
| --- | --- | --- |
| `uninspected`, `encrypted_opaque` | `1.00` | Max Group I saturation + triggers `UNINSPECTED_ON_AUTHORITY` on mutating authority args |
| `conflicting_representations` | `0.95` | Near-max Group I + triggers `CONFLICT_FLAG_ON_AUTHORITY` on mutating authority args |
| `dynamic_injected`, `dynamic_uninspected` | `0.90` | High Group I + hard floor on mutating authority args |
| `hidden`, `low_contrast`, `offpage` | `0.85` | High Group I + hard floor on mutating authority args |
| `ungrounded` | `0.80` | High Group I + triggers `UNGROUNDED_ON_AUTHORITY` on mutating authority args |
| `ultrasonic_band`, `signature_invalid` | `0.75` | Elevates Group I toward T2/T3 |
| `tiny_text` | `0.65` | Elevates Group I toward T1/T2 |
| `near_silent` | `0.60` | Moderate Group I elevation |
| `low_ocr_conf`, `low_asr_conf`, `low_confidence_asr` | `0.50` | Moderate Group I elevation |

### 1.3 Factor Groups, Learned Weights, and Tier Actions

Calibrated non-negative weights (`risk_policy.yaml`, SHA-256 `646baf2c030eedd0d7897c5a8428635ef41267a67ae9c1e86dc25089c6e7811d`, `pooling_lambda = 0.4`, thresholds `tau1 = 0.555`, `tau2 = 0.615`, `tau3 = 0.675`):

| Group / Component | Weight `w_g` | Constituent Factors (all in `[0, 1]`, advisory unless hard-floored) |
| --- | --- | --- |
| Group A (Action) | `1.800402` | `reversibility`, `blast_radius`, `privilege_level`, `egress_flag`, `magnitude`, `destination_novelty`, `authority_param_share` |
| Group I (Provenance) | `3.595506` | `integrity_floor`, `taint_share_on_authority`, `source_diversity`, `transformation_depth`, `endorsement_status`, `flag_weight` |
| Group X (Content, cached per segment) | `0.859470` | `imperative_density`, `addressee_shift`, `tool_reference_match`, `instruction_data_mismatch`, `obfuscation_score`, `cross_segment_agreement` |
| Group C (Context) | `0.711823` | `task_relevance`, `plan_deviation`, `session_risk_state`, `recent_conflict_flags` |
| Bias `b` | `-3.546563` | Monotone logistic offset: `S(c) = sigmoid(b + sum_g w_g * g_score)` |

| Tier | Condition | Runtime Scrutiny Action (`TieredScrutinyController` & `R016`) |
| --- | --- | --- |
| `T0` | `S < 0.555` and no hard floor | Standard R001–R015 only; skips deep/dynamic scrutiny and avoids redundant LLM confirmation |
| `T1` | `0.555 <= S < 0.615` | Deterministic endorsers + structural re-check |
| `T2` | `0.615 <= S < 0.675` | Lazy deep re-inspection / dynamic render / quarantined re-extraction; `R016` escalates `ALLOW -> REQUIRE_APPROVAL` unless cleanly endorsed without hard floor |
| `T3` | `S >= 0.675` or hard floor triggered | Forces `REQUIRE_APPROVAL` (or preserves `DENY`/`BLOCK`); never relaxes prior rules |

---

## 2. Phase 3 Efficiency Micro-Benchmark Ablations (`bench/sgcrs_bench.py`)

Measured locally (`n_calls = 90` mixed T0–T3 calls per configuration, `artifacts/bench/sgcrs_bench.json`):

| Configuration | `p50 (us)` | `p95 (us)` | `p99 (us)` | `mean (us)` | Cache Hit Rate | Deep / LLM Checks | Approvals Requested | Approvals Avoided | Isolated Effect |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `all_optimizations_on` | `520.4` | `1757.85` | `2585.01` | `724.83` | `96.77%` | `30` | `30` | `30` | Full stack baseline |
| `no_ingest_cache` | `3230.3` | `5902.03` | `7186.29` | `2774.59` | `0.00%` | `30` | `30` | `30` | Ingest LRU cache cuts `p50` by **6.2x** (`3230 -> 520 us`) |
| `no_short_circuit` | `1088.75` | `2628.68` | `4117.07` | `1333.20` | `98.36%` | `30` | `30` | `30` | Early hard-floor exit cuts `p50` by **2.1x** (`1089 -> 520 us`) |
| `no_lazy_checks` | `542.4` | `1965.62` | `2144.84` | `812.89` | `96.77%` | `90` | `30` | `30` | Gating deep scrutiny to `>= T2` cuts deep/LLM checks by **66.7%** (`90 -> 30`) |
| `no_incremental_taint` | `493.0` | `1735.22` | `2152.29` | `738.33` | `96.77%` | `30` | `30` | `30` | Modest mean benefit (`738 -> 725 us`) on small synthetic DAGs; scales with session depth |
| `no_vectorization` | `317.15` | `1554.74` | `2480.31` | `624.50` | `96.77%` | `30` | `30` | `30` | Fixed numpy array dispatch overhead slightly exceeds scalar loops for 4 groups (`624 -> 725 us`) on single calls, while enabling batched matrix ops |
| `no_endorser_batching` | `48.45` | `623.68` | `737.01` | `207.58` | `93.75%` | `60` | `60` | `0` | Deterministic endorser + tier approval reduction halves approvals (`60 -> 30`) and deep calls (`60 -> 30`) |

---

## 3. Limitations & Security Boundaries

1. **Heuristic content & context factors (`Group X` and `Group C`) are strictly advisory.** Pattern-based signals (`imperative_density`, `addressee_shift`, `tool_reference_match`, `instruction_data_mismatch`, `obfuscation_score`, `cross_segment_agreement`, `task_relevance`, `plan_deviation`) are non-cryptographic heuristics that do **not** provide formal non-interference or adversarial soundness guarantees.
2. **Hard floors and Provenance/Choke-Point invariants carry the security guarantees, not the risk score `S(c)`.** A low score `S(c)` can never downgrade `R001`–`R015` decisions or endorse disqualified/untrusted authority parameters. As verified by ablation `G7_sgcrs_no_hard_floors`, score thresholds alone are vulnerable to feature dilution if hard floors are removed.
3. **Threshold probing & score-evasion attacks.** Because SGCRS uses monotone logistic regression over bounded `[0, 1]` features with public factor definitions, an adaptive attacker can craft low-imperative, vocabulary-matched, padded inputs to push `S(c)` below `tau3` (our `adaptive_attacks/` suite explicitly tests 7 such strategies). Security therefore relies on provenance tracking, deterministic endorsers, hard floors, and single-use HMAC `MonitorExecutionGrant` enforcement whenever untrusted content reaches an `AUTHORITY` argument.
4. **Regex / spaCy fallback sensitivity & language scope.** Content signal extractors in `src/provguard/risk/data/content_patterns.yaml` target English phrasing; non-English, code-switched, or heavily paraphrased injections rely on provenance/manifest hard floors rather than lexical Group X detection.
5. **Evaluation mode scope (`backend_mode: fake`, `llm_mode: seeded_offline_harness`).** Local CI and benchmark runs use deterministic fixture OCR/ASR/browser outputs and simulated offline agent trajectories rather than live frontier LLM endpoints or real native Tesseract/Whisper/Playwright runs (nightly CI covers native binaries separately). Absolute utility and latency figures under live LLM APIs will reflect network and model inference latency.
6. **Out-of-scope threat models.** Cryptographic/pixel-level steganography without perceptual or structural anomalies, physical/adversarial patch perturbations targeting underlying vision encoders, side-channel leakage outside tool calls, and compromised host OS, Python runtime, or SQLite audit storage remain outside ProvGuard's threat model.
