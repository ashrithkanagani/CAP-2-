import React, { useCallback, useEffect, useState } from "react";
import {
  getLatestEvaluation,
  getSystemStatus,
  listApprovals,
  listDocuments,
  listStandingApprovals,
  verifyAuditChain,
} from "./api/client";
import type {
  AgentDashboardRunResponse,
  ApprovalRequest,
  ChainVerificationResponse,
  DocumentResponse,
  EvalReportResponse,
  InspectionBundleResponse,
  ProvenanceGraphExport,
  StandingApprovalInfo,
  SystemStatusResponse,
} from "./api/types";
import { ApprovalCenterView } from "./components/ApprovalCenterView";
import { EvaluationChartsView } from "./components/EvaluationChartsView";
import { FileInspectionView } from "./components/FileInspectionView";
import { ProvenanceGraphView } from "./components/ProvenanceGraphView";

type TabId = "inspect" | "provenance" | "approvals" | "eval";

export const App: React.FC = () => {
  const [activeTab, setActiveTab] = useState<TabId>("inspect");
  const [documents, setDocuments] = useState<DocumentResponse[]>([]);
  const [inspection, setInspection] = useState<InspectionBundleResponse | null>(null);
  const [graph, setGraph] = useState<ProvenanceGraphExport | null>(null);
  const [mermaid, setMermaid] = useState<string | null>(null);
  const [approvals, setApprovals] = useState<ApprovalRequest[]>([]);
  const [standingApprovals, setStandingApprovals] = useState<StandingApprovalInfo[]>([]);
  const [evalData, setEvalData] = useState<EvalReportResponse | null>(null);
  const [chain, setChain] = useState<ChainVerificationResponse | null>(null);
  const [sysStatus, setSysStatus] = useState<SystemStatusResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  const refreshCore = useCallback(async () => {
    try {
      const [docs, apps, standing, auditRes, latestEval, statusRes] = await Promise.all([
        listDocuments(),
        listApprovals(),
        listStandingApprovals(),
        verifyAuditChain(),
        getLatestEvaluation(),
        getSystemStatus(),
      ]);
      setDocuments(docs);
      setApprovals(apps);
      setStandingApprovals(standing);
      setChain(auditRes);
      setSysStatus(statusRes);
      if (latestEval) setEvalData(latestEval);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  useEffect(() => {
    void refreshCore();
  }, [refreshCore]);

  function handleSelectInspection(bundle: InspectionBundleResponse): void {
    setInspection(bundle);
    setGraph(bundle.provenance);
    setMermaid(bundle.mermaid);
    setError(null);
  }

  async function handleAgentCompleted(res: AgentDashboardRunResponse): Promise<void> {
    setGraph(res.provenance);
    setMermaid(res.mermaid);
    await refreshCore();
    if (res.status === "require_approval") {
      setActiveTab("approvals");
    } else {
      setActiveTab("provenance");
    }
  }

  const pendingCount = approvals.filter((a) => a.status === "pending").length;

  return (
    <div className="app-shell">
      <header className="topbar">
        <div>
          <h1>ProvGuard</h1>
          <span className="subtitle">
            Provenance-Aware Information-Flow Firewall (Multimodal + Dynamic + Crypto)
          </span>
        </div>
        <div className="topbar-status">
          {sysStatus && (
            <span
              className={`badge ${
                sysStatus.llm_provider === "scripted" ? "badge-status-pending" : "badge-info"
              }`}
              title="Configured LLM backend in PROVGUARD_LLM_PROVIDER"
            >
              LLM: {sysStatus.llm_provider} ({sysStatus.llm_model})
            </span>
          )}
          {sysStatus && (
            <span className="badge badge-info">
              Crypto:{" "}
              {sysStatus.backends_available.cryptography?.available ? "ready" : "missing"} | OCR:{" "}
              {sysStatus.backends_available.tesseract_binary?.available ? "tesseract" : "fallback"}{" "}
              | Browser:{" "}
              {sysStatus.backends_available.playwright?.available ? "playwright" : "fallback"}
            </span>
          )}
          {chain && (
            <span className={`badge ${chain.valid ? "badge-ok" : "badge-danger"}`}>
              Audit Chain: {chain.valid ? `VALID (${chain.checked_count})` : "TAMPERED"}
            </span>
          )}
        </div>
      </header>

      <nav className="tab-bar">
        <button
          type="button"
          className={`tab-btn ${activeTab === "inspect" ? "tab-active" : ""}`}
          onClick={() => setActiveTab("inspect")}
        >
          File Inspection ({documents.length})
        </button>
        <button
          type="button"
          className={`tab-btn ${activeTab === "provenance" ? "tab-active" : ""}`}
          onClick={() => setActiveTab("provenance")}
        >
          Provenance Graph ({graph?.nodes.length ?? 0})
        </button>
        <button
          type="button"
          className={`tab-btn ${activeTab === "approvals" ? "tab-active" : ""}`}
          onClick={() => setActiveTab("approvals")}
        >
          Approval Center ({pendingCount} pending)
        </button>
        <button
          type="button"
          className={`tab-btn ${activeTab === "eval" ? "tab-active" : ""}`}
          onClick={() => setActiveTab("eval")}
        >
          Evaluation Charts
        </button>
      </nav>

      {error && (
        <div className="error-banner" role="alert">
          <span>{error}</span>
          <button type="button" onClick={() => setError(null)}>
            Dismiss
          </button>
        </div>
      )}

      {activeTab === "inspect" && (
        <FileInspectionView
          documents={documents}
          selectedDocId={inspection?.document_id ?? null}
          inspection={inspection}
          onDocumentsChanged={refreshCore}
          onSelectInspection={handleSelectInspection}
          onAgentCompleted={handleAgentCompleted}
          onError={setError}
        />
      )}

      {activeTab === "provenance" && <ProvenanceGraphView graph={graph} mermaid={mermaid} />}

      {activeTab === "approvals" && (
        <ApprovalCenterView
          approvals={approvals}
          standingApprovals={standingApprovals}
          onRefresh={refreshCore}
          onError={setError}
        />
      )}

      {activeTab === "eval" && (
        <EvaluationChartsView
          evalData={evalData}
          onEvalUpdated={(report) => setEvalData(report)}
          onError={setError}
        />
      )}
    </div>
  );
};
