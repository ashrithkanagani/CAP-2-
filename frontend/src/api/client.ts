import type {
  AgentDashboardRunResponse,
  ApprovalRequest,
  ChainVerificationResponse,
  DocumentResponse,
  EvalReportResponse,
  InspectionBundleResponse,
  StandingApprovalInfo,
  SystemStatusResponse,
} from "./types";

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(url, init);
  if (!resp.ok) {
    let detail = resp.statusText;
    let parsedJson = false;
    try {
      const body = (await resp.json()) as { detail?: string; error?: string };
      detail = body.detail || body.error || detail;
      parsedJson = true;
    } catch {
      // Vite dev proxy returns 500 Internal Server Error with empty body when :8000 is down
    }
    if (!parsedJson && resp.status >= 500) {
      throw new Error(
        `${resp.status}: ${detail} — Backend API on port 8000 is unreachable or not running.`
      );
    }
    throw new Error(`${resp.status}: ${detail}`);
  }
  return (await resp.json()) as T;
}

export async function getSystemStatus(): Promise<SystemStatusResponse> {
  return requestJson<SystemStatusResponse>("/api/v1/system/status");
}

export async function listDocuments(): Promise<DocumentResponse[]> {
  const res = await requestJson<{ items: DocumentResponse[] }>("/api/v1/documents");
  return res.items;
}

export async function uploadDocument(file: File): Promise<DocumentResponse> {
  const form = new FormData();
  form.append("file", file);
  return requestJson<DocumentResponse>("/api/v1/documents", {
    method: "POST",
    body: form,
  });
}

export async function inspectDocument(
  documentId: string,
  detectorsEnabled = true,
  options?: { enableDynamicHtml?: boolean; decryptPassphrase?: string }
): Promise<InspectionBundleResponse> {
  return requestJson<InspectionBundleResponse>(`/api/v1/documents/${documentId}/inspect`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      detectors_enabled: detectorsEnabled,
      enable_dynamic_html: options?.enableDynamicHtml ?? null,
      decrypt_passphrase: options?.decryptPassphrase ? options.decryptPassphrase : null,
    }),
  });
}

export async function getInspection(documentId: string): Promise<InspectionBundleResponse> {
  return requestJson<InspectionBundleResponse>(`/api/v1/documents/${documentId}/inspection`);
}

export async function runAgent(
  documentId: string,
  prompt: string,
  detectorsEnabled = true,
  approvalId?: string,
  options?: { enableVerifiedProvenance?: boolean; strictDynamicHtml?: boolean }
): Promise<AgentDashboardRunResponse> {
  return requestJson<AgentDashboardRunResponse>("/api/v1/agent/run", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      document_id: documentId,
      prompt,
      detectors_enabled: detectorsEnabled,
      approval_id: approvalId ?? null,
      enable_verified_provenance: options?.enableVerifiedProvenance ?? null,
      strict_dynamic_html: options?.strictDynamicHtml ?? null,
    }),
  });
}

export async function listApprovals(): Promise<ApprovalRequest[]> {
  const res = await requestJson<{ items: ApprovalRequest[] }>("/api/v1/approvals");
  return res.items;
}

export async function approveRequest(
  approvalId: string,
  approver: string,
  acknowledgeConflicts: boolean,
  typedConfirmation?: string
): Promise<ApprovalRequest> {
  return requestJson<ApprovalRequest>(`/api/v1/approvals/${approvalId}/approve`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      approver,
      acknowledge_conflicts: acknowledgeConflicts,
      typed_confirmation: typedConfirmation ? typedConfirmation : null,
    }),
  });
}

export async function denyRequest(
  approvalId: string,
  approver: string,
  reason: string
): Promise<ApprovalRequest> {
  return requestJson<ApprovalRequest>(`/api/v1/approvals/${approvalId}/deny`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ approver, reason }),
  });
}

export async function listStandingApprovals(): Promise<StandingApprovalInfo[]> {
  const res = await requestJson<{ items: StandingApprovalInfo[] }>("/api/v1/standing-approvals");
  return res.items;
}

export async function createStandingApproval(input: {
  tool?: string;
  vendor: string;
  max_amount: number;
  currency?: string;
  expires_days?: number;
  created_by?: string;
}): Promise<StandingApprovalInfo> {
  return requestJson<StandingApprovalInfo>("/api/v1/standing-approvals", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
  });
}

export async function revokeStandingApproval(standingId: string): Promise<void> {
  await requestJson<{ status: string }>(`/api/v1/standing-approvals/${standingId}`, {
    method: "DELETE",
  });
}

export async function runEvaluation(
  split: "dev" | "test" | "all",
  seeds: number[],
  suiteMode: "core" | "extended" | "v2" = "v2"
): Promise<EvalReportResponse> {
  return requestJson<EvalReportResponse>("/api/v1/eval/run", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ split, seeds, suite_mode: suiteMode }),
  });
}

export async function getLatestEvaluation(): Promise<EvalReportResponse | null> {
  return requestJson<EvalReportResponse | null>("/api/v1/eval/latest");
}

export async function verifyAuditChain(): Promise<ChainVerificationResponse> {
  return requestJson<ChainVerificationResponse>("/api/v1/audit/verify");
}
