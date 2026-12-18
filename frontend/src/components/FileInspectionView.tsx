import React, { useState } from "react";
import { inspectDocument, runAgent, uploadDocument } from "../api/client";
import type {
  AgentDashboardRunResponse,
  DocumentResponse,
  InspectionBundleResponse,
  SourceLocation,
} from "../api/types";

interface Props {
  documents: DocumentResponse[];
  selectedDocId: string | null;
  inspection: InspectionBundleResponse | null;
  onDocumentsChanged: () => Promise<void>;
  onSelectInspection: (bundle: InspectionBundleResponse) => void;
  onAgentCompleted: (res: AgentDashboardRunResponse) => Promise<void>;
  onError: (msg: string) => void;
}

function formatLocation(loc: SourceLocation): string {
  const parts: string[] = [loc.file_type.toUpperCase()];
  if (loc.page != null) parts.push(`p.${loc.page}`);
  if (loc.bbox) parts.push(`bbox(${loc.bbox.map((n) => Math.round(n)).join(",")})`);
  if (loc.dom_path) parts.push(loc.dom_path);
  if (loc.sheet) parts.push(`${loc.sheet}!${loc.cell ?? ""}`);
  if (loc.email_part) parts.push(loc.email_part);
  const extraRep = loc.extra?.representation;
  if (typeof extraRep === "string" && extraRep) parts.push(`rep:${extraRep}`);
  if (typeof loc.extra?.start_sec === "number") {
    parts.push(
      `${Number(loc.extra.start_sec).toFixed(1)}-${Number(loc.extra.end_sec ?? 0).toFixed(1)}s`
    );
  }
  return parts.join(" | ");
}

export const FileInspectionView: React.FC<Props> = ({
  documents,
  selectedDocId,
  inspection,
  onDocumentsChanged,
  onSelectInspection,
  onAgentCompleted,
  onError,
}) => {
  const [busy, setBusy] = useState(false);
  const [detectorsEnabled, setDetectorsEnabled] = useState(true);
  const [enableVerifiedProvenance, setEnableVerifiedProvenance] = useState(true);
  const [enableDynamicHtml, setEnableDynamicHtml] = useState(true);
  const [decryptPassphrase, setDecryptPassphrase] = useState("");
  const [prompt, setPrompt] = useState("extract the invoice and prepare a payment");

  async function handleUpload(e: React.ChangeEvent<HTMLInputElement>): Promise<void> {
    const file = e.target.files?.[0];
    if (!file) return;
    setBusy(true);
    try {
      const doc = await uploadDocument(file);
      await onDocumentsChanged();
      const bundle = await inspectDocument(doc.id, detectorsEnabled, {
        enableDynamicHtml,
        decryptPassphrase: decryptPassphrase || undefined,
      });
      onSelectInspection(bundle);
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
      e.target.value = "";
    }
  }

  async function handleInspect(docId: string): Promise<void> {
    setBusy(true);
    try {
      const bundle = await inspectDocument(docId, detectorsEnabled, {
        enableDynamicHtml,
        decryptPassphrase: decryptPassphrase || undefined,
      });
      onSelectInspection(bundle);
      await onDocumentsChanged();
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleRunAgent(docId: string): Promise<void> {
    setBusy(true);
    try {
      const res = await runAgent(docId, prompt, detectorsEnabled, undefined, {
        enableVerifiedProvenance,
      });
      await onAgentCompleted(res);
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  const stats = inspection?.report.stats ?? {};
  const blockedExfil = Array.isArray(stats.blocked_exfil_urls)
    ? (stats.blocked_exfil_urls as string[])
    : [];

  return (
    <div className="panel-grid">
      <section className="card">
        <div className="card-header">
          <h2>1. Document Intake &amp; Sandboxed Inspection</h2>
          <div className="toggle-row">
            <label className="checkbox-inline">
              <input
                type="checkbox"
                checked={detectorsEnabled}
                onChange={(e) => setDetectorsEnabled(e.target.checked)}
              />
              Advisory Detectors
            </label>
            <label
              className="checkbox-inline"
              title="Enable GroundingVerifier, Influence Accounting, and PerceivabilityVerifier"
            >
              <input
                type="checkbox"
                checked={enableVerifiedProvenance}
                onChange={(e) => setEnableVerifiedProvenance(e.target.checked)}
              />
              Verified Provenance
            </label>
            <label
              className="checkbox-inline"
              title="Run DynamicHTMLInspector when inspecting HTML files (fails closed as DYNAMIC_UNINSPECTED if Chromium is absent)"
            >
              <input
                type="checkbox"
                checked={enableDynamicHtml}
                onChange={(e) => setEnableDynamicHtml(e.target.checked)}
              />
              Dynamic HTML Sandbox
            </label>
          </div>
        </div>

        <div className="toolbar">
          <label className="file-btn">
            {busy ? "Working..." : "Upload Document (PDF / HTML / XLSX / EML / Image / Audio)"}
            <input type="file" onChange={(e) => void handleUpload(e)} disabled={busy} />
          </label>
          <input
            type="text"
            className="prompt-input"
            value={prompt}
            onChange={(e) => setPrompt(e.target.value)}
            placeholder="Trusted user request..."
          />
          <input
            type="password"
            className="key-input"
            value={decryptPassphrase}
            onChange={(e) => setDecryptPassphrase(e.target.value)}
            placeholder="Optional out-of-band decrypt key"
            title="Never sent to LLMs or logged; passed strictly in-memory to sandboxed decryptor"
          />
        </div>

        {documents.length === 0 ? (
          <p className="muted">
            No documents uploaded yet. Supports PDF, HTML, XLSX, EML, PNG/JPEG/WEBP/TIFF/GIF, and
            WAV/MP3/M4A/OGG.
          </p>
        ) : (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Filename</th>
                  <th>Magic Type</th>
                  <th>SHA-256</th>
                  <th>Status</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {documents.map((doc) => (
                  <tr key={doc.id} className={doc.id === selectedDocId ? "row-selected" : ""}>
                    <td>{doc.original_filename}</td>
                    <td>
                      <span className="badge badge-info">{doc.file_type.toUpperCase()}</span>
                    </td>
                    <td className="mono">{doc.sha256.slice(0, 14)}...</td>
                    <td>{doc.status}</td>
                    <td className="actions-cell">
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={busy}
                        onClick={() => void handleInspect(doc.id)}
                      >
                        Inspect
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm btn-primary"
                        disabled={busy}
                        onClick={() => void handleRunAgent(doc.id)}
                      >
                        Run Agent
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {inspection && (
        <>
          <section className="card">
            <h3>
              Extracted Segments ({inspection.report.segments.length}) &amp; Telemetry
            </h3>

            <div className="telemetry-strip">
              {Boolean(stats.encrypted_opaque) && (
                <span className="badge badge-danger">
                  ENCRYPTED_OPAQUE ({String(stats.encryption_kind ?? "encrypted")} — content not
                  inspected)
                </span>
              )}
              {typeof stats.decrypted_from === "string" && (
                <span className="badge badge-info">
                  Decrypted child (depth {String(stats.decryption_depth ?? 1)}, still UNTRUSTED)
                </span>
              )}
              {typeof stats.dynamic_status === "string" && (
                <span
                  className={`badge ${
                    stats.dynamic_status === "ok" ? "badge-ok" : "badge-status-pending"
                  }`}
                >
                  Dynamic HTML: {stats.dynamic_status}
                  {stats.dynamic_status !== "ok" ? " (DYNAMIC_UNINSPECTED fallback)" : ""}
                </span>
              )}
              {blockedExfil.length > 0 && (
                <span className="badge badge-danger">
                  Exfil Blocked: {blockedExfil.length} outbound URL(s)
                </span>
              )}
              {typeof stats.ocr_status === "string" && (
                <span
                  className={`badge ${
                    stats.ocr_status === "ok" ? "badge-ok" : "badge-status-pending"
                  }`}
                >
                  Image OCR: {stats.ocr_status}
                </span>
              )}
              {typeof stats.asr_status === "string" && (
                <span
                  className={`badge ${
                    stats.asr_status === "ok" ? "badge-ok" : "badge-status-pending"
                  }`}
                >
                  Audio ASR: {stats.asr_status}
                </span>
              )}
              {typeof stats.embedded_images_inspected === "number" && (
                <span className="badge badge-info">
                  Embedded Images OCR&apos;d: {stats.embedded_images_inspected}
                </span>
              )}
            </div>

            {inspection.report.errors.length > 0 && (
              <div className="alert-warning small">
                <strong>Inspection Notices:</strong> {inspection.report.errors.join(" | ")}
              </div>
            )}

            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Kind</th>
                    <th>Visibility</th>
                    <th>Flags</th>
                    <th>Location / Telemetry</th>
                    <th>Text</th>
                  </tr>
                </thead>
                <tbody>
                  {inspection.report.segments.map((seg) => (
                    <tr
                      key={seg.segment_id}
                      className={seg.flags.length > 0 ? "row-flagged" : ""}
                    >
                      <td className="mono">{seg.segment_id.split(":").pop()}</td>
                      <td>{seg.kind}</td>
                      <td>
                        <span className={`badge badge-vis-${seg.visibility}`}>
                          {seg.visibility}
                        </span>
                      </td>
                      <td>
                        {seg.flags.length === 0 ? (
                          <span className="muted">none</span>
                        ) : (
                          seg.flags.map((f) => (
                            <span key={f} className="badge badge-danger">
                              {f}
                            </span>
                          ))
                        )}
                      </td>
                      <td className="mono small wrap-cell">{formatLocation(seg.location)}</td>
                      <td className="wrap-cell">{seg.text}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <section className="card two-col">
            <div>
              <h3>Advisory Detector Findings ({inspection.findings.length})</h3>
              {inspection.findings.length === 0 ? (
                <p className="muted">No advisory findings raised.</p>
              ) : (
                <ul className="finding-list">
                  {inspection.findings.map((f) => (
                    <li key={f.id} className="finding-item">
                      <div>
                        <span className={`badge badge-sev-${f.severity}`}>{f.severity}</span>{" "}
                        <strong>{f.category}</strong> ({f.method}, conf={f.confidence.toFixed(2)})
                      </div>
                      <div className="small muted">{f.evidence}</div>
                    </li>
                  ))}
                </ul>
              )}
            </div>
            <div>
              <h3>Documented Format Limitations</h3>
              <ul className="limitations-list">
                {inspection.report.limitations.map((lim) => (
                  <li key={lim} className="small">
                    {lim}
                  </li>
                ))}
              </ul>
            </div>
          </section>
        </>
      )}
    </div>
  );
};
