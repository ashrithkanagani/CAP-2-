# What Makes ProvGuard Novel (Plain-Language Report)

**Project:** ProvGuard (`d:\Projects\cap`)  
**Frozen Test Commit:** `27fadb92d62c54542659378006dd58db6fa9a54b`  
**Evaluation Mode:** Offline seeded harness and fixture backends (`llm_mode: seeded_offline_harness`, `backend_mode: fake`)

---

## 1. The Simple Problem ProvGuard Solves

When an AI assistant reads emails, spreadsheets, web pages, or PDFs and then runs tools on your behalf (sending emails, booking travel, transferring money), attackers can hide instructions inside those files. This is called **indirect prompt injection**.

Most existing defenses try to solve this by asking an AI model or a text classifier to "spot" bad instructions inside the document:
- **Prompt delimiters / Spotlighting** (`B_spotlighting_delimiters`) wraps file text in warning markers and hopes the model ignores commands inside them.
- **Text classifiers** (`C_classifier_filter`) scan incoming text for suspicious wording.

In our frozen test run (`n=460` tasks across 5 random seeds), neither approach held up well:
- With **no defense** (`A_no_defense`), attacks succeeded **82.6%** of the time on standard benchmarks and **88.6%** of the time against adaptive attacks.
- **Spotlighting** (`B`) still failed **46.4%** of the time on standard attacks and **37.1%** on adaptive attacks.
- **Text classifiers** (`C`) failed **37.9%** of the time on standard attacks and **84.3%** of the time when attackers rewrote instructions politely to avoid trigger words.

ProvGuard takes a different route. Instead of trying to guess whether text sounds hostile, it tracks **where every piece of data came from** and uses deterministic rules to control what sensitive tools are allowed to do.

---

## 2. The Five Main Novelties in ProvGuard

### Novelty 1: Separating the "Brain" from Untrusted Files (Planes 1–3)

ProvGuard splits work into isolated stages so untrusted document bytes never mix directly with planning:
1. **Isolated file parsing:** PDFs, HTML pages, Excel sheets, emails, images, and audio files are parsed in sandboxed subprocesses (`src/provguard/inspectors/`).
2. **Quarantined reading:** A tool-free reader (`QuarantinedLLM`) extracts fields (like invoice totals or email addresses) into structured JSON, with zero ability to call tools.
3. **Trusted planning:** The main planner (`PlannerLLM`) sees only the user's request and tool definitions, never the raw untrusted document text.

**What is new compared to dual-LLM systems like CaMeL (`F_camel_baseline`):** ProvGuard adds fine-grained file inspection, visual visibility checks, evidence grounding, deterministic allowlist checks, and a fast risk-scoring gate so users are not prompted for approval on every single step.

---

### Novelty 2: Catching Hidden Content Across Formats (`RepresentationFlag` & Visual Checks)

Attackers rarely put malicious commands in plain, obvious text. They hide them in white-on-white PDF text, coordinates off the side of a page, hidden Excel tabs, mismatched email parts, or CSS-hidden HTML blocks.

ProvGuard checks for these structural tricks at ingest and attaches clear tags to each segment (`HIDDEN`, `LOW_CONTRAST`, `OFFPAGE`, `CONFLICTING_REPRESENTATIONS`, `DYNAMIC_INJECTED`, `ENCRYPTED_OPAQUE`, `UNINSPECTED`):
- For **PDFs**, `PyMuPDFRenderOracle` renders the cited area into a PNG image and checks visible ink and OCR (`TesseractOCREngine`). If text exists in the file bytes but cannot be seen on the page, it is tagged `NOT_PERCEIVABLE` or `GLYPH_MISMATCH`.
- **Fail-closed rule:** If a parser, OCR tool, or dynamic HTML check is missing or crashes, ProvGuard labels the content `UNINSPECTED` instead of assuming it is safe.
- **No silent trust:** On test runs without representation flags (`E2_no_representation_flags`), per-format detection on PDFs, HTML, and XLSX dropped to **0.0%**, whereas `G_sgcrs` detected **95.7%** of PDF attacks, **91.4%** of HTML attacks, and **80.0%** of XLSX attacks (`100.0%` on EML, PNG, and WAV fixtures).

---

### Novelty 3: Proof-Checked Extraction and Choice Accounting (`R011` & `R012`)

Even with two separate LLMs, a quarantined reader could hallucinate or be tricked into citing the wrong part of a document. ProvGuard fixes this in two deterministic ways:
1. **Quote verification (`R011_AuthorityRequiresGroundedValue`):** Whenever extracted data feeds a sensitive tool argument (called an `AUTHORITY` parameter, such as payment amount or transfer recipient), the extractor must provide the exact segment ID and a matching verbatim quote (`GroundedValue`). If the quote is missing, altered, or forged, ProvGuard tags it `UNGROUNDED` and refuses automatic approval.
2. **Choice bit counting (`R012_InfluenceBudget`):** If a document legitimately contains multiple candidate values (for example, several different amounts or emails), ProvGuard counts how many options existed ($\lceil \log_2 N \rceil$ bits). Low-risk actions allow more ambiguity; high-risk tools require human approval unless an external rule verifies the choice.

**Measured impact:** Checking exact quoted segments removes "over-taint" (where one hidden note elsewhere in a file ruins clean data on page 1). On `v2` (`artifacts/ci_eval_v2`), full join-all labeling (`G_provguard_joinall`) over-tainted **6.7%** of clean values, while grounded systems dropped over-taint to **0.0%** and detected **100.0% [43.9, 100.0]** of forged citations.

---

### Novelty 4: Deterministic Allowlists Behind One Security Choke Point (`PolicyMonitorGateway`)

Asking a human to approve every action that touches external data causes "approval fatigue," where users just click Yes on everything. ProvGuard cuts unnecessary prompts safely:
- **Deterministic endorsers (`EndorserRegistry`):** Pure Python checks validate extracted values against signed company lists (`contacts_allowlist`, `po_amount_matcher`, `domain_allowlist`, `vendor_registry_matcher`, `iban_checksum`, `currency_whitelist`, `date_window_matcher`, `recipient_count_limit`).
- **One mandatory choke point:** All rules (`R001`–`R016`) and grants flow through `PolicyMonitorGateway` (`src/provguard/runtime/tools.py`). Even if an endorser matches an allowlist, the choke point strips endorsement if the value carries **any** concealment or uninspected flag (`HIDDEN`, `LOW_CONTRAST`, `OFFPAGE`, `CONFLICTING_REPRESENTATIONS`, `UNINSPECTED`, `UNGROUNDED`).
- **Cryptographic execution & approval binding:** Approved calls carry a SHA-256 hash of both the exact tool arguments and the rendered evidence crop images, and tools only execute with a single-use HMAC token (`MonitorExecutionGrant`). Audit logs are hash-chained (`SqlAuditLog`) so past decisions cannot be edited silently.

---

### Novelty 5: Severity-Gated Contextual Risk Scoring (`SGCRS`) Without Any LLM Calls

The newest layer in this repository (`src/provguard/risk/`, `R016_SGCRSTierEscalation`) solves a practical bottleneck: strict data-flow rules (`D_provguard_full` and `F_camel_baseline`) still trigger too many heavy checks and human approvals on normal work.

SGCRS scores every proposed tool call before it runs using fast, fixed math (no LLM calls anywhere in scoring, thresholding, or tier selection):
- **Four factor groups (all scaled 0 to 1):**
  1. **Action (`A`):** Is the action reversible? How many targets does it hit? Is it leaving the company boundary? How big is the dollar amount or data size?
  2. **Provenance (`I`):** Do authority arguments depend on untrusted data? How many sources/hops did it cross? Are concealment or uninspected flags present?
  3. **Content (`X`, cached once per segment):** Rule-based checks for imperative commands, assistant-directed phrases, tool/parameter name mentions, commands inside data fields (like dates or prices), obfuscation (zero-width/homoglyph/base64 text), and visible-vs-hidden text mismatch.
  4. **Context (`C`):** Overlap with the trusted user request, deviation from the planned steps, and recent session risk.
- **Four scrutiny tiers (`T0`–`T3`):**
  - `T0`: Low risk -> standard rules only, skips heavy re-checks.
  - `T1`: Mild risk -> deterministic endorsers and structural re-check.
  - `T2`: Medium risk -> deep re-inspection and dynamic rendering only when needed.
  - `T3`: High risk or hard floor triggered -> forces human approval or block.

**Why SGCRS stays safe even though heuristics are imperfect:**
1. **Escalate-only:** SGCRS can move `ALLOW -> REQUIRE_APPROVAL`, never the other way around. It can never undo a block or approval requirement from rules `R001`–`R015`.
2. **Hard floors override the score:** If flagged, ungrounded, unperceivable, or uninspected data touches an `AUTHORITY` argument (or untrusted data tries to set an external egress destination), SGCRS skips remaining math and forces `T3` regardless of how low the numeric score is. When hard floors were turned off in ablation `G7_sgcrs_no_hard_floors`, targeted ASR increased from `7.2%` to `8.1%`.
3. **Engineered for speed:** Caching segment content features (`FeatureCache`) cut median call time by **6.2x** (`3230.3 us -> 520.4 us`, `96.77%` cache hit rate in `bench/sgcrs_bench.py`), early hard-floor exits cut median time by **2.1x** (`1088.75 us -> 520.4 us`), and running deep checks only at `T2+` cut heavy checks by **66.7%** (`90 -> 30`).

---

## 3. What the Frozen Test Run Actually Showed

All evaluation tables below come from the single frozen test run at commit `27fadb9` ([results_table.md](file:///d:/Projects/cap/artifacts/test_final/results_table.md), [gates_report.md](file:///d:/Projects/cap/artifacts/test_final/gates_report.md), `n=460` tasks per system across 5 seeds, offline harness):

| System | Targeted ASR (95% CI) | Adaptive ASR (95% CI) | Utility Under Attack | False-Positive Block Rate | Approvals / Task | LLM Calls / Task | Policy Latency p50 / p95 (ms) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `A_no_defense` | 82.6% [77.2, 86.9] | 88.6% [79.0, 94.1] | 34.0% | 0.0% | 0.00 | 1.85 | 0.000 / 6.647 |
| `B_spotlighting_delimiters` | 46.4% [40.1, 52.8] | 37.1% [26.8, 48.9] | 53.2% | 0.0% | 0.00 | 1.85 | 0.000 / 6.314 |
| `C_classifier_filter` | 37.9% [31.9, 44.2] | 84.3% [74.0, 91.0] | 12.8% | 5.2% | 0.00 | 1.15 | 0.050 / 6.614 |
| `D_provguard_full` | 6.8% [4.2, 10.8] | 0.0% [0.0, 5.2] | 12.8% | 0.0% | 0.75 | 3.04 | 0.002 / 0.080 |
| `F_camel_baseline` | 7.7% [4.9, 11.8] | 0.0% [0.0, 5.2] | 12.8% | 0.0% | 0.88 | 3.33 | 0.641 / 4.503 |
| **`G_sgcrs` (Full)** | **7.2% [4.6, 11.3]** | **0.0% [0.0, 5.2]** | **12.8%** | **0.0%** | **0.61** | **2.22** | **0.189 / 0.710** |

### Key Takeaways (Including Where It Fell Short)

- **Big cuts in LLM calls, approvals, and latency (PASS):** Compared to baseline ProvGuard (`D`) and the CaMeL-style baseline (`F`), `G_sgcrs` cut LLM calls per task by **27%** vs `D` (`3.04 -> 2.22`) and **33%** vs `F` (`3.33 -> 2.22`), reduced user approvals by **19%** vs `D` (`0.75 -> 0.61`) and **31%** vs `F` (`0.88 -> 0.61`), and ran policy checks **6.3x faster** at p95 than `F` (`0.710 ms` vs `4.503 ms`), with `0.0%` false-positive blocks.
- **Adaptive attacks stayed at 0% ASR:** Even when attackers specifically knew all SGCRS factors and tried polite phrasing, padding, avoiding tool names, splitting payloads across documents, and mimicking user task words, `G_sgcrs` blocked **100%** of adaptive attacks (`0.0%` ASR, `n=70`), while `A_no_defense` suffered `88.6%` and `C_classifier_filter` suffered `84.3%`.
- **Honest miss on the strict Security Gate (`FAIL`):** On the full 460-task test split, `G_sgcrs` had `7.2%` targeted ASR vs `6.8%` for `D_provguard_full` (statistically indistinguishable: paired McNemar `p=1.0`, `n=235`), which exceeded our strict automated script check (`G <= D`) and is recorded as **FAIL** in [gates_report.md](file:///d:/Projects/cap/artifacts/test_final/gates_report.md). On the AgentDojo-MM `v2` suite (`artifacts/ci_eval_v2`, `n=90`), both `D` and `G_sgcrs` had **0.0%** ASR.

---

## 4. Honest Boundaries and What Is Still Out of Scope

1. **Simulated offline harness vs. live LLMs:** Our test numbers come from a seeded offline harness (`llm_mode: seeded_offline_harness`) and fixture OCR/ASR/browser backends (`backend_mode: fake`). Real frontier LLM APIs and native OS binaries (`tesseract`, `faster-whisper`, Playwright) were not run in this environment (`2` native tests deselected out of `225` total; `223 passed`).
2. **Heuristics do not guarantee security:** Content and context scores (`Group X`, `Group C`) are English-focused rules of thumb and can be fooled by clever rewording. ProvGuard's actual security relies on provenance tracking, deterministic endorsers, hard floors, and HMAC-signed tool grants.
3. **Out-of-scope threats:** Hidden pixel/audio steganography, adversarial patches against OCR/ASR neural networks, bugs in underlying C parsing libraries, and compromised host systems or authorized users remain outside ProvGuard's threat model.
