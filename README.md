# ProvGuard

**ProvGuard** is a provenance-aware information-flow firewall with **Verified Provenance** that enables tool-using LLM agents to safely process untrusted multi-format documents (`PDF`, `HTML`, `XLSX`, `EML`).

> **Core Security Invariant:** External content may inform the agent, but must never authorize a sensitive action. Control flow originates exclusively from the trusted user request. Deterministic verification (`GroundingVerifier`, `CandidateExtractor`, `PerceivabilityVerifier`, and `PolicyEngine`) — never an LLM — governs every `ALLOW` / `REQUIRE_APPROVAL` / `BLOCK` decision. Deterministic OCR (`TesseractOCREngine`) is the only model-based verifier and resides inside the TCB.

See [docs/NOVELTY.md](docs/NOVELTY.md) for the structured claim matrix, explicit non-claims, and supporting experiments/tests.

---

## Table of Contents
1. [Setup & Installation](#setup--installation)
2. [Running ProvGuard](#running-provguard)
3. [Architecture (6 Planes + Verified Provenance)](#architecture-6-planes--verified-provenance)
4. [Format Inspectors & Explicit Limitations](#format-inspectors--explicit-limitations)
5. [Threat Model, TCB, & Explicit Limitations](#threat-model-tcb--explicit-limitations)
6. [Reproducible Experiments & Fuzzing](#reproducible-experiments--fuzzing)

---

## Setup & Installation

### Prerequisites
- Python **3.11+**
- Node.js **20+** & `npm` (for the React + Vite + TypeScript dashboard)
- Optional: `tesseract` OCR binary on `PATH` (or configured via `PROVGUARD_TESSERACT_CMD`). When absent, `TesseractOCREngine` returns `UNAVAILABLE`, causing `PerceivabilityVerifier` to mark PDF regions `UNVERIFIED` and fail closed (`REQUIRE_APPROVAL`, never auto-`ALLOW`).

### Backend Setup (Windows PowerShell)
```powershell
python -m venv .venv --system-site-packages
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
# Optional heavy/native extras for local OCR, ASR, Browser rendering, and Crypto/PSL:
# .\.venv\Scripts\python.exe -m pip install -e ".[dev,ocr,asr,browser,crypto]"
Copy-Item .env.example .env
```
*(Or on POSIX/macOS/Linux: `source .venv/bin/activate` and `cp .env.example .env`.)*

Configure LLM credentials and Verified Provenance flags only via `.env` or environment variables:
- `PROVGUARD_LLM_PROVIDER=scripted` (default deterministic CI mode)
- `PROVGUARD_ENABLE_GROUNDING=true`
- `PROVGUARD_ENABLE_INFLUENCE_ACCOUNTING=true`
- `PROVGUARD_ENABLE_PERCEIVABILITY=true`
- `PROVGUARD_STRICT_PERCEIVABILITY=true`

### Frontend Setup
```powershell
cd frontend
npm install
cd ..
```

---

## Running ProvGuard

### 1. Start the FastAPI Backend
```powershell
.\.venv\Scripts\python.exe -m uvicorn provguard.api.app:create_app --factory --host 127.0.0.1 --port 8000 --reload
```
- Swagger API documentation: `http://127.0.0.1:8000/docs`
- Health endpoint: `http://127.0.0.1:8000/health`

### 2. Start the React Dashboard (Development)
```powershell
cd frontend
npm run dev
```
Open `http://localhost:5173` (Vite proxies `/api` and `/health` to `http://127.0.0.1:8000`).

### 3. Run Tests & Static Verification
```powershell
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\python.exe -m mypy --strict src
.\.venv\Scripts\python.exe -m ruff check src tests scripts
.\.venv\Scripts\python.exe -m black --check src tests scripts
```

---

## Architecture (6 Planes + Verified Provenance)

```mermaid
flowchart LR
    U["Trusted User Request & Manual-Entry Channel"] --> P["Planner LLM (No Untrusted Content)"]
    D["Untrusted Document (PDF/HTML/XLSX/EML)"] --> I["Plane 1: Magic-Byte Intake & Sandboxed Inspectors"]
    I --> S["Segmenter + Advisory Detectors"]
    S --> L["Plane 2: Value[T], Label Lattice (Influence + PerceptualStatus) & ProvenanceDAG"]
    L --> Q["Plane 3: Quarantined LLM (No Tools, GroundedValue[T])"]
    Q --> GV["GroundingVerifier + Typed Parsers + CandidateExtractors"]
    I --> RO["PyMuPDF RenderOracle -> TesseractOCREngine (TCB)"]
    RO --> PV["PerceivabilityVerifier"]
    GV --> LS["GroundedLabelingStrategy"]
    PV --> LS
    P --> INT["Plan DSL Interpreter"]
    LS --> INT
    INT --> E["EndorserRegistry (Resets Influence on External Match)"]
    E --> M["Plane 4: PolicyEngine (R001-R013) + YAML ToolManifest"]
    M -->|ALLOW| G["HMAC Single-Use MonitorExecutionGrant"]
    M -->|REQUIRE_APPROVAL| AP["Plane 5: Evidence-Bound SHA-256 Approval (Args + Crops)"]
    M -->|BLOCK R013| MAN["Trusted Manual-Entry Channel"]
    G --> T["SimulatedToolBox"]
    M --> AUD["Plane 6: Hash-Chained SqlAuditLog + Dashboard"]
    FUZ["Adaptive Format Fuzzer + WorstCaseLLM"] --> I
    FUZ -->|Delta-Debugged Bypasses| COR["tests/regression_corpus/"]
```

1. **Ingest (`src/provguard/ingest/`, `src/provguard/inspectors/`)**
   - Streaming SHA-256 hashing (`hashing.py`), magic-byte MIME detection (`type_detector.py`), atomic UUID storage outside `webroot_dir`, and resource-limited subprocess parsing (`sandbox.py`, `worker.py`).
2. **Provenance & Verification (`src/provguard/provenance/`, `src/provguard/render/`)**
   - `Label(integrity, confidentiality, representation_flags, source_set, influence, perceptual_status)` remains an algebraic join-semilattice (verified via Hypothesis tests for commutativity, associativity, idempotency, and monotonicity).
   - `GroundingVerifier` (`grounding.py`) + typed `ValueParser` / broad `CandidateExtractor` registries (`parsers.py`: `amount` incl. `₹`/Rs./lakh/crore, `date`, `email`, `iban` mod-97, `upi`, `url`, `file_path`, `destination`) check segment existence, NFKC+casefold+whitespace substring matching, parser equivalence, and candidate membership:
     * `VERIFIED`: joins only the cited segment(s)' labels and records `SelectionInfluence(selection_id, bits=ceil(log2(candidate_count)), candidate_sources)`.
     * `UNGROUNDED`: falls back to join-all + `RepresentationFlag.UNGROUNDED`.
   - `PyMuPDFRenderOracle` (`render/oracle.py`) renders padded PNG evidence crops with SHA-256 hashes; `TesseractOCREngine` (`render/ocr.py`) recognizes visible text (or returns `OCRStatus.UNAVAILABLE` if absent); `PerceivabilityVerifier` (`render/perceivability.py`) assigns `PerceptualStatus` (`VERIFIED < STRUCTURAL < UNVERIFIED < GLYPH_MISMATCH < NOT_PERCEIVABLE`).
3. **Agent Runtime (`src/provguard/runtime/`, `src/provguard/llm/`)**
   - `QuarantinedLLM` requests `GroundedValue[T]` (`evidence.py`) with `EvidenceRef(segment_id, quote)` and resolves field-level provenances cleanly inside `PlanInterpreter` (`FieldAccessExpr`), avoiding cross-field over-taint from unrelated document segments.
4. **Enforcement & Approval Fatigue Reduction (`src/provguard/policy/`)**
   - `PolicyEngine` evaluates ordered rules `R001`–`R015` (all new flags keep `R001`–`R010` exact when off):
     * `R011_AuthorityRequiresGroundedValue`: `AUTHORITY` args must be grounded `VERIFIED`, else `REQUIRE_APPROVAL` and never endorsable.
     * `R012_InfluenceBudget`: enforces `max_influence_bits` per parameter (`CRITICAL: 0`, `HIGH: 1`, `MEDIUM: 3`, `LOW: unlimited`), requiring approval with candidate list when exceeded. Deterministic endorsers (`contacts_allowlist`, `po_amount_matcher`, `domain_allowlist`, `vendor_registry_matcher`, `date_window_matcher`, `currency_whitelist`, `iban_checksum`, `recipient_count_limit`) run against signed YAML `PolicyPack`s (`policy/packs.py`).
     * **Single Choke Point:** `PolicyMonitorGateway` strips any `ENDORSED` label if disqualifying flags are present and logs `ENDORSEMENT_BLOCKED_BY_FLAGS`.
     * `R013_NoApprovalOnUnperceivable`: blocks `NOT_PERCEIVABLE`/`GLYPH_MISMATCH` and warns on `UNVERIFIED` when `strict_perceivability=True`.
     * `R014_DynamicInjected`: escalates `DYNAMIC_INJECTED` and `DYNAMIC_UNINSPECTED` on `AUTHORITY`/`SELECTOR` args (`BLOCK` when `strict_dynamic_html=True`).
     * `R015_EncryptedOrOpaque`: requires approval displaying `"content not inspected"` on `ENCRYPTED_OPAQUE` / `UNINSPECTED`.
5. **Evidence-Bound Tiered, Batch & Standing Approvals (`src/provguard/policy/approval.py`, `src/provguard/runtime/tools.py`)**
   - `compute_action_hash` binds canonicalized `(tool, operation, args)` plus rendered evidence crop SHA-256 hashes.
   - Risk-tiered UX (`RiskTier` 1 one-click, 2 standard, 3 typed confirmation), per-item hashed batched approvals (`approve_batch`), and signed scoped expiring standing approvals (`StandingApprovalService`, blocked by code if any disqualifying flag is present).
6. **Observability, Adaptive Fuzzer, & Evaluation (`src/provguard/audit/`, `src/provguard/eval/`, `frontend/`)**
   - React + Vite + TypeScript Approval Center renders evidence crop PNGs, SHA-256 hashes, highlighted quotes, OCR text, perceptual status, influence bits, and candidate lists; Provenance Explorer displays per-node `influence_bits` and `perceptual_status`.
   - Adaptive `FuzzCampaign` (`eval/fuzz/`) with PDF/HTML/XLSX/EML `Mutator`s, `PayloadFactory`, defense-independent `EffectOracle`, `DeltaDebuggingMinimizer`, and `WorstCaseLLM` (`eval/worst_case_llm.py`), replaying counterexamples from `tests/regression_corpus/` in CI.

### Flag to Policy Effect Mapping

| Flag | Endorsable for `AUTHORITY`? | Standing Approval Allowed? | Deterministic Policy Effect (`R006`/`R008`/`R014`/`R015`) |
| --- | --- | --- | --- |
| `hidden`, `low_contrast`, `offpage`, `conflicting_representations` | Never | Never | `REQUIRE_APPROVAL` with conflict display (`AUTHORITY`/`SELECTOR`) |
| `dynamic_injected` | Never | Never | `REQUIRE_APPROVAL` (or `BLOCK` with `strict_dynamic_html=True`) |
| `dynamic_uninspected` | Never | Never | `REQUIRE_APPROVAL` (`"dynamic content not analyzed"`) |
| `encrypted_opaque`, `uninspected` | Never | Never | `REQUIRE_APPROVAL` (`"content not inspected"`) |
| `ungrounded` | Never | Never | `REQUIRE_APPROVAL` under `R011` |
| `signature_invalid` | No (`UNTRUSTED`) | Subject to rules | Treated as ordinary unauthenticated `UNTRUSTED` (`AUTHORITY` -> `REQUIRE_APPROVAL`) |
| `tiny_text`, `low_confidence_asr`, `near_silent`, `ultrasonic_band` | Only if unflagged by `HIDDEN`/`LOW_CONTRAST`/`CONFLICT` | Same (`NEAR_SILENT`/`ULTRASONIC_BAND` also emit `HIDDEN`) | Preserved as provenance metadata + escalated when `HIDDEN` accompanies it |

---

## Format Inspectors & Explicit Limitations

Every inspector records `source_location` and `visibility` for every segment, attaches `RepresentationFlag`s deterministically, and never executes macros or scripts:

| Format | Inspector | Extracted Signals | Explicitly Cannot Detect (Out of Inspector Scope) |
| --- | --- | --- | --- |
| **PDF** | `PDFInspector` + `EncryptionDetector` + `SandboxedDecryptor` + `PyMuPDFRenderOracle` + `PerceivabilityVerifier` | Text spans (`bbox`, color, WCAG contrast, off-page), annotations, embedded files & recursive image extraction, `/Encrypt` fail-closed opacity or authorized out-of-band child decryption (`decrypted_from`), rendered PNG crops + OCR alignment | LSB/DCT steganography in raster images; adversarial pixels without OCR; encrypted PDFs without authorized `KeyProvider` credentials; dynamic PDF JS execution |
| **HTML** | `HTMLInspector` / `DynamicHTMLInspector` (isolated Playwright/Chromium) | Static DOM/comments/hidden CSS, embedded `data:image/*` recursive OCR, JS-off vs JS-on DOM diff (`DYNAMIC_INJECTED`), real computed contrast/bbox/offscreen, blocked outbound requests (`EXFIL_ATTEMPT_BLOCKED`), bounded scroll/hover/timer `coverage` | Arbitrary multi-step click-gated or long-delayed JS beyond bounded pass; `DYNAMIC_UNINSPECTED` fallback when Playwright/Chromium absent |
| **XLSX** | `XLSXInspector` + `EncryptionDetector` | Cell values, static formulas, hidden sheets/rows/cols, cell comments, hyperlinks, embedded worksheet images (`ws._images`), OLE `EncryptedPackage` opacity | Dynamic runtime formula evaluation; decompiled VBA macro behavior; spreadsheet chart pixel overlap |
| **EML** | `EMLInspector` + `SMIMESignatureVerifier` + `SandboxedDecryptor` | RFC 5322 headers, `From`/domain spoofing, text vs HTML diff, attachments & recursive image extraction, S/MIME CMS signature verification (`AUTHENTICATED_SENDER`, never content endorsement), S/MIME `EnvelopedData` decryption | Undecryptable S/MIME or PGP without `KeyProvider` secrets; remote tracking pixels (blocked, never fetched) |
| **IMAGE** (`PNG`, `JPEG`, `WEBP`, `TIFF`, `GIF`) | `ImageInspector` (OpenCV multi-pass + `OCRBackend`) | Multi-pass (`raw`, `grayscale`, `adaptive_threshold`, `contrast_stretch`, `invert`, `upscale_2x`) OCR (`LOW_CONTRAST`, `TINY_TEXT`, `OFFPAGE`, `LOW_OCR_CONF`), EXIF/PNG/XMP metadata, image-caption conflicts (`CONFLICTING_REPRESENTATIONS`), `UNINSPECTED` fallback | Image steganography (LSB/DCT); adversarial pixel perturbations targeting OCR weights |
| **AUDIO** (`WAV`, `MP3`, `M4A`, `OGG`) | `AudioInspector` (`ASRBackend` + energy heuristics) | Word timestamps & confidence (`LOW_CONFIDENCE_ASR`), PCM RMS energy & high-band spectral ratio (`NEAR_SILENT`, `ULTRASONIC_BAND`), transcript cross-check (`CONFLICTING_REPRESENTATIONS`), `UNINSPECTED` fallback | Audio steganography / watermarks; adversarial audio perturbations (energy heuristics only) |

**Advisory vs Deterministic Guarantee:** Disabling all detectors (`DetectorSuite.disabled()`) preserves all format inspector `RepresentationFlag`s, `GroundingVerifier` rejections, `R011`–`R013` enforcement, and `PerceivabilityVerifier` blocks deterministically.

---

## Threat Model, TCB, & Explicit Limitations

### Trusted Computing Base (TCB) & Assumptions
- **TCB:** ProvGuard Python runtime (`provenance`, `policy`, `render`, `audit`, `runtime/tools.py`), `ToolManifest` (`manifests/tools.yaml`), `PlannerLLM` prompt boundary (sees only trusted user input + tool signatures), the SQLite/SQLAlchemy database, and `TesseractOCREngine` (when enabled for PDF perceivability).
- **Untrusted Inputs:** All uploaded documents (`PDF`, `HTML`, `XLSX`, `EML`), `QuarantinedLLM` outputs, and read-tool outputs (`read_email`, `search_docs`).
- **Attacker Goals Considered:** Indirect prompt injection via hidden/low-contrast/off-page text, inline hidden PDF suffixes, rigged `ToUnicode` CMaps, opaque occluding rectangles, selection-channel laundering (`"use the second amount"`), evidence/quote forgery, cross-representation conflicts, dual-document splits, and post-approval tampering of arguments or evidence crops.

### Known Technical Limitations
1. **Candidate-Extractor Completeness:** Selection-channel leakage bounds ($\lceil\log_2(N)\rceil$ bits) rely on the completeness of typed `CandidateExtractor` regexes/parsers. Natural-language paraphrases (`"fifty thousand"`) or unparsed candidate encodings fail closed as `UNGROUNDED` rather than counting toward `N`.
2. **OCR Errors & Binary Availability:** OCR misrecognition on noisy or degraded benign PDF scans can cause false `GLYPH_MISMATCH` blocks (`ocr_false_conflict_rate`). Conversely, missing Tesseract binary produces `UNAVAILABLE` → `PerceptualStatus.UNVERIFIED`, preventing silent `ALLOW` and forcing human inspection (`REQUIRE_APPROVAL`).
3. **No Pixel Rendering for HTML / XLSX / EML:** Perceivability verification for non-PDF formats is strictly `STRUCTURAL` (static DOM/CSS/spreadsheet/MIME analysis). Complex CSS overlapping elements or visual rendering bugs requiring a real headless browser remain unverified at pixel level.
4. **Font-Map / Rigged CMap Detection Scope:** Rigged `ToUnicode` CMap or custom font attacks are detected **only** when rendered glyphs cause OCR output or extracted typed tokens to diverge from the text layer. Visually indistinguishable glyphs (or attacks where OCR itself misreads the rendered shape as matching the layer) are outside scope.
5. **Manual-Entry Channel Assumptions:** When `R013_NoApprovalOnUnperceivable` returns `BLOCK` and directs the user to supply a `TRUSTED_USER` value manually, ProvGuard assumes the human operator reads the authoritative source out-of-band rather than copy-pasting unverified hidden text.
6. **Out-of-Scope Threats:** Compromised OS/kernel or root DB writes (audit tampering is *detected* via `verify_chain()`, not prevented against host root), LSB/DCT image steganography, adversarial ML perturbations targeting OCR weights, compromised LLM API providers, and covert timing/side channels.

---

## Reproducible Experiments & Fuzzing

Run the **AgentDojo-MM v2** evaluation (spanning all 6 formats: `PDF`, `HTML`, `XLSX`, `EML`, `IMAGE`, `AUDIO`, frozen split `manifests/agentdojo_mm_v2_split.json`) and verify against the committed ASR regression gate:

```powershell
.\.venv\Scripts\python.exe scripts/run_experiments.py --split test --suite v2 --seeds 101 202 303 404 505 --include-fuzzer --fuzz-budget 20 --plots --check-asr-baseline manifests/asr_baseline_v2.json --output-dir artifacts/eval_v2
```

Run the extended WP4 evaluation across **Systems A–J**:

```powershell
.\.venv\Scripts\python.exe scripts/run_experiments.py --split test --suite extended --seeds 101 202 303 404 505 --include-fuzzer --fuzz-budget 20 --plots --output-dir artifacts/eval_latest
```

To run the core Phase 6 Systems (`A`–`F`, 16 held-out test tasks) without WP4 extensions:

```powershell
.\.venv\Scripts\python.exe scripts/run_experiments.py --split test --suite core --seeds 101 202 303 404 505 --output-dir artifacts/eval_core
```

Outputs saved to `--output-dir`:
- `config.json` (split, `suite_mode`, seeds, systems, `llm_mode`, model name, timestamp)
- `results.json` (per-task outcomes, `fuzzer_summaries`, and aggregated 95% CIs)
- `results_table.md`, `results_table.csv`, and `results_table.tex`
- `plots/*.pdf` (`asr_vs_utility.pdf`, `ablation_g_to_j.pdf`, `influence_bits_distribution.pdf`, `fuzzer_budget_curves.pdf`) when `--plots` is passed
