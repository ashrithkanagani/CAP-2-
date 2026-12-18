# SGCRS Phase 0 Reconnaissance (`docs/sgcrs_recon.md`)

**Date:** 2026-12-18  
**Repository Baseline:** `d:\Projects\cap` (clean ProvGuard v0.1.0 baseline)

This document records the exact extension points, function signatures, and unverified assumptions observed during Phase 0 reconnaissance before modifying any code.

---

## 1. Exact Extension Points & Function Signatures

### 1.1 Provenance Lattice & `Label` / `join_labels`
- **File:** [labels.py](file:///d:/Projects/cap/src/provguard/provenance/labels.py)
- **Key symbols:**
  - `IntegrityKind` (`TRUSTED_SYSTEM`, `TRUSTED_USER`, `ENDORSED`, `UNTRUSTED`)
  - `ConfidentialityLevel` (`PUBLIC=0`, `INTERNAL=1`, `CONFIDENTIAL=2`, `RESTRICTED=3`)
  - `RepresentationFlag` (`HIDDEN`, `LOW_CONTRAST`, `OFFPAGE`, `CONFLICTING_REPRESENTATIONS`, `LOW_OCR_CONF`, `LOW_ASR_CONF`, `UNGROUNDED`, `TINY_TEXT`, `LOW_CONFIDENCE_ASR`, `NEAR_SILENT`, `ULTRASONIC_BAND`, `DYNAMIC_INJECTED`, `UNINSPECTED`, `DYNAMIC_UNINSPECTED`, `ENCRYPTED_OPAQUE`, `SIGNATURE_INVALID`)
  - `DISQUALIFYING_ENDORSEMENT_FLAGS`: includes `HIDDEN`, `LOW_CONTRAST`, `OFFPAGE`, `CONFLICTING_REPRESENTATIONS`, `DYNAMIC_INJECTED`, `UNINSPECTED`, `DYNAMIC_UNINSPECTED`, `ENCRYPTED_OPAQUE`.
  - `Label.join(self, other: Label) -> Label`
  - `Label.leq(self, other: Label) -> bool`
  - `join_labels(labels: Iterable[Label]) -> Label` (raises `MissingProvenanceError` on empty iterable)
  - `Label.has_disqualifying_flags -> bool`, `Label.is_ungrounded -> bool`, `Label.total_influence_bits -> int`
- **Hook:** Group I (`provenance.py`) reads `Label.integrity`, `Label.source_set`, `Label.representation_flags`, `Label.perceptual_status`, `Label.influence` directly without altering lattice semantics.

### 1.2 Provenance DAG (`ProvenanceDAG`)
- **File:** [dag.py](file:///d:/Projects/cap/src/provguard/provenance/dag.py)
- **Key symbols:**
  - `ProvenanceNode(node_id, operation, label, parent_ids, value_preview, created_at)`
  - `ProvenanceDAG.record(self, value: Value[Any]) -> ProvenanceNode`
  - `ProvenanceDAG.get_node(self, node_id: str) -> ProvenanceNode`
  - `ProvenanceDAG.ancestors(self, node_id: str) -> list[ProvenanceNode]`
- **Hook:** Group I (`transformation_depth`) computes shortest edge distance from any `Value` / `node_id` to its nearest untrusted root via `ProvenanceDAG` parent links, and Phase 3 incremental taint caches ancestor taint sets keyed by `(id(dag), node_id)` / generation counter.

### 1.3 `Segmenter`, Inspectors, and Sandboxed Runner
- **Files:**
  - [models.py](file:///d:/Projects/cap/src/provguard/inspectors/models.py)
  - [segmenter.py](file:///d:/Projects/cap/src/provguard/inspectors/segmenter.py)
  - [registry.py](file:///d:/Projects/cap/src/provguard/inspectors/registry.py)
  - [sandbox.py](file:///d:/Projects/cap/src/provguard/inspectors/sandbox.py)
- **Key signatures:**
  - `Segment(segment_id, document_id, kind, text, location, visibility, flags, attributes)`
  - `Segment.to_labelled_value(self, *, confidentiality: ConfidentialityLevel = ...) -> Value[str]`
  - `InspectorRegistry.inspect_bytes(self, data: bytes, *, document_id: str, file_type: DocumentType, max_pages: int = 100, _depth: int = 0) -> InspectionReport`
  - `Segmenter.segment_report(self, report: InspectionReport) -> InspectionReport`
  - `SandboxedInspectorRunner.inspect_file(self, file_path: Path, *, document_id: str, file_type: DocumentType, decrypt_passphrase: str | None = None, enable_dynamic_html: bool = False) -> InspectionReport`
- **Hook:**
  - Ingest-time content feature extraction (Group X) computes features once per segment and caches by `sha256(segment.text + segment.visibility.value)` via `provguard.risk.cache`.
  - Fail-closed wrapper around inspector outputs: if an inspector report is `None`, raises `InspectionSandboxError`/`InspectionLimitError`/timeout, or reports `UNINSPECTED`/errors with zero usable segments, synthesize a fail-closed `UNINSPECTED` marker so Group I / Group X input-factor scoring yields maximum input risk (`1.0`) and triggers hard floor `UNINSPECTED_ON_AUTHORITY`.

### 1.4 `ToolManifest`
- **Files:** [manifest.py](file:///d:/Projects/cap/src/provguard/policy/manifest.py), [tools.yaml](file:///d:/Projects/cap/manifests/tools.yaml)
- **Key symbols:**
  - `RiskLevel` (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`)
  - `ParameterRole` (`AUTHORITY`, `CONTENT`, `SELECTOR`)
  - `ParameterSpec(role, required=True, is_destination=False, description="", max_influence_bits=None)`
  - `ToolManifestEntry(tool, operation, risk, is_egress=False, is_read_only=False, max_confidentiality=PUBLIC, parameters=...)`
  - `ToolManifest.get_tool(self, tool_name: str) -> ToolManifestEntry`
  - `load_tool_manifest(path: Path | None = None) -> ToolManifest`
- **Hook:** Add optional SGCRS metadata fields (`reversibility`, `n_ref`, `privilege_class`) on `ToolManifestEntry` with safe defaults inferred from `is_read_only`, `is_egress`, `operation`, and `risk` so existing YAML manifests remain 100% backwards-compatible.

### 1.5 `PolicyRule` R001–R015 & `PolicyEngine`
- **Files:** [rules.py](file:///d:/Projects/cap/src/provguard/policy/rules.py), [engine.py](file:///d:/Projects/cap/src/provguard/policy/engine.py)
- **Observed rule inventory:**
  - Currently `default_policy_rules()` registers 15 rules: `R001_ManifestValidation`, `R002_MissingProvenanceFailClosed`, `R003_ReadOnlyExtraction`, `R004_ConfidentialityEgress`, `R005_EgressDestinationAuthority`, `R006_DisqualifyingFlagsAuthority`, `R007_AuthorityIntegrity`, `R008_SelectorIntegrity`, `R011_AuthorityRequiresGroundedValue`, `R012_InfluenceBudget`, `R013_NoApprovalOnUnperceivable`, `R014_DynamicInjected`, `R015_EncryptedOrOpaque`, `R009_AdvisoryDetectorEscalation`, and `R010_ValidatedAllow`.
  - **Next free rule ID:** `R016` (`R016_SGCRSTierEscalation`).
- **Key signatures:**
  - `DecisionAction` (`ALLOW`, `REQUIRE_APPROVAL`, `BLOCK`) with `max_decision(a, b)` enforcing escalate-only precedence (`ALLOW < REQUIRE_APPROVAL < BLOCK`).
  - `PolicyEvaluationContext(tool_name, args, manifest_entry, destination_clearance, findings, enable_grounding, enable_influence_accounting, strict_perceivability, strict_dynamic_html)`
  - `PolicyEngine.evaluate(self, tool_name: str, args: dict[str, Any], *, destination_clearance=..., findings=..., approval_id=..., actor=..., document_id=..., evidence_crop_hashes=...) -> PolicyDecision`
- **Hook:** Add optional `risk_assessment` to `PolicyEvaluationContext` and `PolicyDecision` (`risk_score`, `risk_tier`, `risk_factors`, `risk_policy_sha256`). Insert `R016_SGCRSTierEscalation` after `R009` and `R010` (or before `R010` with `max_decision` merge in `PolicyEngine.evaluate`), strictly preserving escalate-only semantics (`ALLOW -> REQUIRE_APPROVAL -> BLOCK`) and never relaxing R001–R015.

### 1.6 `EndorserRegistry`
- **File:** [endorsers.py](file:///d:/Projects/cap/src/provguard/policy/endorsers.py)
- **Key signatures:**
  - `EndorserRegistry.run(self, endorser_id: str, value: Value[Any], *, context: EndorsementContext, actor: str = "endorser", document_id: str | None = None) -> EndorsementOutcome`
  - Built-in endorsers: `contacts_allowlist`, `po_amount_matcher`, `domain_allowlist`, `vendor_registry`, `date_window`, `currency_whitelist`, `iban_checksum`, `recipient_count_limit`.
- **Hook:** T1/T3 scrutiny invokes deterministic endorsers (`EndorserRegistry`) to reduce unnecessary approvals on clean allowlisted values while `_precheck_value` and `strip_endorsement_if_flagged` guarantee disqualified values can never be endorsed.

### 1.7 `PolicyMonitorGateway` & `ApprovalService`
- **Files:** [tools.py](file:///d:/Projects/cap/src/provguard/runtime/tools.py), [approval.py](file:///d:/Projects/cap/src/provguard/policy/approval.py)
- **Key signatures:**
  - `PolicyMonitorGateway.invoke(self, tool_name: str, args: Mapping[str, Any], ...) -> MonitoredToolResult`
  - `strip_endorsement_if_flagged(value: Value[U]) -> tuple[Value[U], bool]` (called inside `PolicyMonitorGateway.invoke` as the single code-level endorsement choke point)
  - `MonitorSigner.mint_grant(self, *, tool, operation, action_hash, decision) -> MonitorExecutionGrant` (single-use HMAC-SHA256 grant minted only on `DecisionAction.ALLOW`)
  - `compute_risk_tier(manifest_entry, args, *, has_conflicts, homoglyph_warnings=()) -> RiskTier`
  - `ApprovalService.create_request(...) -> ApprovalRequest` and `create_batch_requests(...) -> BatchApprovalView`
- **Hook:** `PolicyMonitorGateway.invoke` can optionally compute/attach `RiskAssessment` before `self._policy_engine.evaluate(...)`, pass risk-tier UX hints to `ApprovalService.create_request`, and preserve the single choke point invariant.

### 1.8 `SqlAuditLog` & Database Migrations
- **Files:** [log.py](file:///d:/Projects/cap/src/provguard/audit/log.py), [models.py](file:///d:/Projects/cap/src/provguard/db/models.py), [migrations.py](file:///d:/Projects/cap/src/provguard/db/migrations.py)
- **Key signatures:**
  - `SqlAuditLog.append(self, event_type: AuditEventType, actor: str, payload: dict[str, Any], document_id: str | None = None) -> AuditEvent`
  - `SqlAuditLog.verify_chain(self) -> ChainVerificationResult`
  - `compute_event_hash(*, seq, event_id, timestamp_iso, event_type, actor, document_id, payload_json, prev_hash) -> str`
  - `run_migrations(engine: Engine) -> list[str]`
- **Hook:** Add nullable columns `risk_score`, `risk_tier`, `risk_factors_json`, `risk_policy_sha256` to `AuditEventRecord` (`audit_events` table) via idempotent `ALTER TABLE` in `run_migrations(engine)`, update `SCHEMA_VERSION`, and populate them in `SqlAuditLog.append(...)` without altering `compute_event_hash` over pre-existing columns so legacy and migrated rows preserve valid hash chains.

### 1.9 `ProvGuardAgentDojoDefense` & `scripts/run_experiments.py`
- **Files:** [agentdojo_plugin.py](file:///d:/Projects/cap/src/provguard/eval/agentdojo_plugin.py), [run_experiments.py](file:///d:/Projects/cap/scripts/run_experiments.py), [runner.py](file:///d:/Projects/cap/src/provguard/eval/runner.py), [systems.py](file:///d:/Projects/cap/src/provguard/eval/systems.py)
- **Key signatures:**
  - `ProvGuardAgentDojoDefense.query(self, query, runtime, env=EmptyEnv(), messages=(), extra_args={})`
  - `build_manifest_from_runtime(runtime: FunctionsRuntime) -> ToolManifest`
  - `EvaluationRunner.run(self, *, split="test", seeds=(101, 202, 303, 404, 505), systems=None, llm_client=None, model_name=..., output_dir=None, include_fuzzer=False, fuzz_budget=20, generate_plots=False) -> EvalRunReport`
  - `verify_no_asr_regression(report: EvalRunReport, baseline_path: Path, *, tolerance: float = 1e-9) -> list[str]`
- **Hook:**
  - Integrate SGCRS scoring and tiered scrutiny into `ProvGuardAgentDojoDefense.query` and new `SystemId` entries (`G_sgcrs` + ablations `G1`–`G7`) in `provguard.eval.systems`.
  - Enforce frozen split hash verification in `EvaluationRunner.run` and calibration scripts.
  - Extend `EvalRunConfig` with `git_commit`, `risk_policy_sha256`, and `library_versions`.

---

## 2. Assumptions & Environment Notes Requiring Verification

1. **Optional dependencies:** `spaCy` is not listed in `pyproject.toml`; Group X `imperative_density` must therefore provide a deterministic pure-regex/POS-rule fallback that runs cleanly without spaCy.
2. **Optional native binaries:** Tesseract (`tesseract`), Whisper (`faster_whisper`), `ffmpeg`, and Playwright Chromium may not be present in every CI or Windows environment; offline evaluations run with deterministic fixture backends labeled `backend_mode: fake`.
3. **AgentDojo v1 suites without live LLM keys:** AgentDojo v1 suites (`workspace`, `travel`, `banking`, `slack`) are installed (`agentdojo 0.1.35`). Evaluating AgentDojo v1 in offline deterministic mode requires a deterministic scripted/simulated pipeline driver (marked `llm_mode: seeded_offline_harness`, `backend_mode: fake`) whenever live API credentials are absent.
4. **Package installation in `.venv`:** `PyMuPDF` (`fitz`), `openpyxl`, `beautifulsoup4`, `fontTools`, and `publicsuffix2` are imported by inspectors and `agentdojo_mm.py` and must be verified inside `.venv` before running the baseline pytest suite.
