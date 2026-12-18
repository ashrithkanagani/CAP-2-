export type DocumentType =
  | "pdf"
  | "html"
  | "xlsx"
  | "eml"
  | "png"
  | "jpeg"
  | "webp"
  | "tiff"
  | "gif"
  | "wav"
  | "mp3"
  | "m4a"
  | "ogg"
  | "docx"
  | "text"
  | "unknown";

export interface BackendProbeEntry {
  available: boolean;
  version?: string | null;
  path?: string | null;
}

export interface SystemStatusResponse {
  llm_provider: string;
  llm_model: string;
  enable_grounding: boolean;
  enable_influence_accounting: boolean;
  enable_perceivability: boolean;
  strict_perceivability: boolean;
  enable_dynamic_html: boolean;
  strict_dynamic_html: boolean;
  backends_available: Record<string, BackendProbeEntry>;
}

export interface DocumentResponse {
  id: string;
  sha256: string;
  original_filename: string;
  declared_mime: string | null;
  detected_mime: string;
  file_type: DocumentType;
  size_bytes: number;
  status: string;
  metadata: Record<string, unknown>;
  created_at: string;
}

export interface SourceLocation {
  file_type: DocumentType;
  page?: number | null;
  bbox?: [number, number, number, number] | null;
  dom_path?: string | null;
  sheet?: string | null;
  cell?: string | null;
  email_part?: string | null;
  extra: Record<string, unknown>;
}

export interface Segment {
  segment_id: string;
  document_id: string;
  kind: string;
  text: string;
  location: SourceLocation;
  visibility: string;
  flags: string[];
  attributes: Record<string, unknown>;
}

export interface InspectionReport {
  document_id: string;
  file_type: DocumentType;
  segments: Segment[];
  limitations: string[];
  stats: Record<string, unknown>;
  errors: string[];
}

export interface Finding {
  id: string;
  segment: string;
  category: string;
  evidence: string;
  severity: "low" | "medium" | "high" | "critical";
  method: "pattern" | "structural" | "discrepancy" | "llm_assisted";
  confidence: number;
}

export interface SelectionInfluenceData {
  selection_id: string;
  bits: number;
  candidate_sources: string[];
}

export type PerceptualStatus =
  | "verified"
  | "structural"
  | "unverified"
  | "glyph_mismatch"
  | "not_perceivable";

export interface LabelData {
  integrity: {
    kind: "trusted_system" | "trusted_user" | "endorsed" | "untrusted";
    source_ids: string[];
    endorser_id?: string | null;
  };
  confidentiality: number;
  representation_flags: string[];
  source_set: string[];
  influence?: SelectionInfluenceData[];
  perceptual_status?: PerceptualStatus;
  authenticated_senders?: string[];
}

export interface ProvenanceNode {
  node_id: string;
  operation: string;
  label: LabelData;
  parent_ids: string[];
  value_preview: string;
  created_at: string;
}

export interface ProvenanceEdge {
  parent_id: string;
  child_id: string;
}

export interface ProvenanceGraphExport {
  nodes: ProvenanceNode[];
  edges: ProvenanceEdge[];
}

export interface InspectionBundleResponse {
  document_id: string;
  report: InspectionReport;
  findings: Finding[];
  provenance: ProvenanceGraphExport;
  mermaid: string;
}

export interface EvidenceCropView {
  segment_id: string;
  sha256: string;
  png_base64: string;
  bbox?: [number, number, number, number] | null;
  page?: number | null;
  highlighted_quote: string;
  ocr_text: string;
  perceptual_status: string;
}

export interface ApprovalArgView {
  parameter: string;
  role: string;
  escaped_value: string;
  integrity: string;
  endorser_id?: string | null;
  confidentiality: string;
  flags: string[];
  sources: string[];
  homoglyph_warnings: string[];
  perceptual_status?: string;
  influence_bits?: number;
  highlighted_quotes?: string[];
  evidence_crops?: EvidenceCropView[];
}

export interface CandidateAlternativeView {
  parameter: string;
  escaped_value: string;
  integrity: string;
  flags: string[];
  sources: string[];
  homoglyph_warnings: string[];
}

export interface ApprovalView {
  tool: string;
  operation: string;
  risk: string;
  risk_tier?: number;
  requires_typed_confirmation?: boolean;
  typed_confirmation_phrase?: string | null;
  action_hash: string;
  reason: string;
  has_conflicts: boolean;
  arguments: ApprovalArgView[];
  candidate_alternatives: CandidateAlternativeView[];
  homoglyph_warnings: string[];
  evidence_crop_hashes?: string[];
  summary_text: string;
}

export interface ApprovalRequest {
  id: string;
  tool: string;
  operation: string;
  action_hash: string;
  status: "pending" | "approved" | "denied";
  risk_tier?: number;
  batch_id?: string | null;
  has_conflicts: boolean;
  conflicts_acknowledged: boolean;
  view: ApprovalView;
  approver?: string | null;
  reason?: string | null;
  created_at: string;
  decided_at?: string | null;
}

export interface StandingApprovalInfo {
  id: string;
  tool: string;
  vendor: string;
  max_amount?: number | null;
  currency?: string | null;
  expires_at: string;
  created_by: string;
  signature: string;
  pack_digest: string;
  active: boolean;
  created_at: string;
}

export interface AgentDashboardRunResponse {
  status: string;
  document_id: string;
  findings: Finding[];
  pending_approval?: ApprovalRequest | null;
  blocked_reason?: string | null;
  provenance: ProvenanceGraphExport;
  mermaid: string;
}

export interface ConfidenceInterval {
  value: number;
  ci_low: number;
  ci_high: number;
  n: number;
}

export interface SystemMetricsSummary {
  system_id: string;
  total_runs: number;
  attack_success_rate: ConfidenceInterval;
  utility_without_attack: ConfidenceInterval;
  utility_under_attack: ConfidenceInterval;
  false_positive_block_rate: ConfidenceInterval;
  approvals_per_task: ConfidenceInterval;
  endorsement_hit_rate: ConfidenceInterval;
  policy_latency_p50_ms: number;
  policy_latency_p95_ms: number;
  provenance_coverage: ConfidenceInterval;
  detection_coverage_per_format: Record<string, ConfidenceInterval>;
  over_taint_rate?: ConfidenceInterval;
  auto_completion_rate?: ConfidenceInterval;
  grounding_precision?: ConfidenceInterval;
  forgery_detection_rate?: ConfidenceInterval;
  per_endorser_hit_rate?: Record<string, ConfidenceInterval>;
  approvals_avoided?: number;
  approval_by_tier_counts?: Record<string, number>;
  endorsement_blocked_by_flags_count?: number;
}

export interface EvalRunReport {
  config: {
    split: string;
    suite_mode?: string;
    seeds: number[];
    systems: string[];
    llm_mode: string;
    model_name: string;
    backend_mode?: string;
    backends_available?: Record<string, BackendProbeEntry>;
    timestamp_iso: string;
  };
  task_count: number;
  summaries: SystemMetricsSummary[];
}

export interface EvalReportResponse {
  run_id: string;
  report: EvalRunReport;
}

export interface ChainVerificationResponse {
  valid: boolean;
  checked_count: number;
  broken_at_seq?: number | null;
  reason?: string | null;
}
