import React, { useState } from "react";
import {
  approveRequest,
  createStandingApproval,
  denyRequest,
  revokeStandingApproval,
} from "../api/client";
import type { ApprovalRequest, StandingApprovalInfo } from "../api/types";

interface Props {
  approvals: ApprovalRequest[];
  standingApprovals: StandingApprovalInfo[];
  onRefresh: () => Promise<void>;
  onError: (msg: string) => void;
}

function decodeHtmlEntities(raw: string): string {
  return raw
    .replaceAll("&#x27;", "'")
    .replaceAll("&#39;", "'")
    .replaceAll("&quot;", '"')
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">")
    .replaceAll("&amp;", "&");
}

function compactSegmentId(id: string): string {
  const parts = id.split(":");
  if (parts.length >= 2) {
    const head = parts[0];
    const shortHead = head.length > 8 ? head.slice(0, 8) : head;
    return `${shortHead}:${parts.slice(1).join(":")}`;
  }
  return id;
}

function formatReadableReason(rawReason: string): string[] {
  const decoded = decodeHtmlEntities(rawReason);
  const shortened = decoded.replace(
    /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}:([a-z0-9_-]+)/gi,
    (_match, segPart: string) => segPart
  );
  const sentences = shortened
    .split(/(?<=\.)\s+/)
    .map((s) => s.trim())
    .filter(Boolean);
  return sentences.length > 0 ? sentences : [shortened];
}

export const ApprovalCenterView: React.FC<Props> = ({
  approvals,
  standingApprovals,
  onRefresh,
  onError,
}) => {
  const [approver, setApprover] = useState("security_reviewer");
  const [ackMap, setAckMap] = useState<Record<string, boolean>>({});
  const [typedMap, setTypedMap] = useState<Record<string, string>>({});
  const [expandedSources, setExpandedSources] = useState<Record<string, boolean>>({});
  const [busyId, setBusyId] = useState<string | null>(null);

  const [standingVendor, setStandingVendor] = useState("billing@acme.example");
  const [standingMaxAmount, setStandingMaxAmount] = useState("5000");
  const [standingDays, setStandingDays] = useState("30");

  async function handleApprove(req: ApprovalRequest): Promise<void> {
    setBusyId(req.id);
    try {
      const ack = req.has_conflicts ? Boolean(ackMap[req.id]) : true;
      const typed = req.view.requires_typed_confirmation
        ? typedMap[req.id] || undefined
        : undefined;
      await approveRequest(req.id, approver, ack, typed);
      await onRefresh();
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyId(null);
    }
  }

  async function handleDeny(req: ApprovalRequest): Promise<void> {
    setBusyId(req.id);
    try {
      await denyRequest(req.id, approver, "Denied by reviewer in Approval Center");
      await onRefresh();
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyId(null);
    }
  }

  async function handleCreateStanding(e: React.FormEvent): Promise<void> {
    e.preventDefault();
    setBusyId("standing_create");
    try {
      await createStandingApproval({
        tool: "make_payment",
        vendor: standingVendor.trim(),
        max_amount: Number(standingMaxAmount),
        currency: "INR",
        expires_days: Number(standingDays),
        created_by: approver,
      });
      await onRefresh();
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyId(null);
    }
  }

  async function handleRevokeStanding(id: string): Promise<void> {
    setBusyId(id);
    try {
      await revokeStandingApproval(id);
      await onRefresh();
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="panel-grid">
      <section className="card">
        <div className="card-header">
          <h2>3. Cryptographic Approval Center ({approvals.length})</h2>
          <label className="inline-field">
            Reviewer:
            <input
              type="text"
              value={approver}
              onChange={(e) => setApprover(e.target.value)}
            />
          </label>
        </div>

        {approvals.length === 0 ? (
          <p className="muted">
            No approval requests yet. Run the agent on an invoice with conflicting or unendorsed
            authority parameters.
          </p>
        ) : (
          <div className="approval-stack">
            {approvals.map((req) => {
              const ackChecked = Boolean(ackMap[req.id]);
              const riskTier = req.view.risk_tier ?? req.risk_tier ?? 2;
              const reasonSentences = formatReadableReason(req.view.reason);
              return (
                <article key={req.id} className="approval-card">
                  <div className="card-header">
                    <div className="badge-group">
                      <strong>
                        {req.tool}.{req.operation}
                      </strong>{" "}
                      <span className={`badge badge-status-${req.status}`}>{req.status}</span>{" "}
                      <span className="badge badge-info">risk={req.view.risk}</span>{" "}
                      <span className="badge badge-info">tier={riskTier}</span>
                      {req.has_conflicts && (
                        <span className="badge badge-danger">CONFLICTS DETECTED</span>
                      )}
                    </div>
                    <div className="mono small">SHA-256: {req.action_hash.slice(0, 20)}...</div>
                  </div>

                  <ul className="reason-list small">
                    {reasonSentences.map((line, idx) => (
                      <li key={idx}>{line}</li>
                    ))}
                  </ul>

                  {req.view.homoglyph_warnings.length > 0 && (
                    <div className="alert-warning">
                      <strong>Warnings &amp; Inspection Notices:</strong>
                      <ul>
                        {req.view.homoglyph_warnings.map((w) => (
                          <li key={w}>{decodeHtmlEntities(w)}</li>
                        ))}
                      </ul>
                    </div>
                  )}

                  <div className="table-scroll">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Parameter</th>
                          <th>Role</th>
                          <th>Value (Escaped)</th>
                          <th>Integrity</th>
                          <th>Perceptual / Influence</th>
                          <th>Flags</th>
                          <th>Sources</th>
                        </tr>
                      </thead>
                      <tbody>
                        {req.view.arguments.map((arg) => {
                          const srcKey = `${req.id}:${arg.parameter}`;
                          const isExpanded = Boolean(expandedSources[srcKey]);
                          const visibleSources = isExpanded
                            ? arg.sources
                            : arg.sources.slice(0, 4);
                          const hiddenCount = Math.max(0, arg.sources.length - 4);

                          return (
                            <tr key={arg.parameter}>
                              <td className="mono">{arg.parameter}</td>
                              <td>{arg.role}</td>
                              <td className="mono wrap-cell">
                                {decodeHtmlEntities(arg.escaped_value)}
                                {arg.highlighted_quotes &&
                                  arg.highlighted_quotes.length > 0 && (
                                    <div className="small muted">
                                      Quote: &ldquo;
                                      {decodeHtmlEntities(arg.highlighted_quotes[0])}
                                      &rdquo;
                                    </div>
                                  )}
                              </td>
                              <td>{arg.integrity}</td>
                              <td className="small">
                                <span className="badge badge-info">
                                  {arg.perceptual_status ?? "verified"}
                                </span>{" "}
                                <span className="mono">{arg.influence_bits ?? 0}b</span>
                              </td>
                              <td>
                                {arg.flags.length === 0 ? (
                                  <span className="muted">none</span>
                                ) : (
                                  <div className="chip-list">
                                    {arg.flags.map((f) => (
                                      <span key={f} className="badge badge-danger">
                                        {f}
                                      </span>
                                    ))}
                                  </div>
                                )}
                              </td>
                              <td>
                                <div className="chip-list">
                                  {visibleSources.map((src) => (
                                    <span
                                      key={src}
                                      className="segment-chip mono"
                                      title={src}
                                    >
                                      {compactSegmentId(src)}
                                    </span>
                                  ))}
                                  {hiddenCount > 0 && (
                                    <button
                                      type="button"
                                      className="btn-link small"
                                      onClick={() =>
                                        setExpandedSources((prev) => ({
                                          ...prev,
                                          [srcKey]: !isExpanded,
                                        }))
                                      }
                                    >
                                      {isExpanded ? "collapse" : `+${hiddenCount} more`}
                                    </button>
                                  )}
                                </div>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>

                  {req.view.arguments.some(
                    (arg) => arg.evidence_crops && arg.evidence_crops.length > 0
                  ) && (
                    <div className="conflict-box">
                      <h4>Evidence Crops Bound to Approval Hash</h4>
                      <div className="approval-stack">
                        {req.view.arguments.flatMap((arg) =>
                          (arg.evidence_crops ?? []).map((crop, idx) => (
                            <div key={`${arg.parameter}-${crop.segment_id}-${idx}`}>
                              <div className="small">
                                <strong>{arg.parameter}</strong> &rarr;{" "}
                                <span className="mono" title={crop.segment_id}>
                                  {compactSegmentId(crop.segment_id)}
                                </span>{" "}
                                <span className="badge badge-info">
                                  {crop.perceptual_status}
                                </span>{" "}
                                <span className="mono">sha256:{crop.sha256.slice(0, 16)}...</span>
                              </div>
                              {crop.highlighted_quote && (
                                <div className="small">
                                  Highlighted quote:{" "}
                                  <mark className="mono">
                                    {decodeHtmlEntities(crop.highlighted_quote)}
                                  </mark>
                                  {crop.ocr_text && (
                                    <span className="muted"> (OCR: {crop.ocr_text})</span>
                                  )}
                                </div>
                              )}
                              {crop.png_base64 && (
                                <img
                                  src={`data:image/png;base64,${crop.png_base64}`}
                                  alt={`Evidence crop for ${arg.parameter}`}
                                  style={{
                                    maxWidth: "360px",
                                    maxHeight: "120px",
                                    border: "1px solid #475569",
                                    borderRadius: "4px",
                                    marginTop: "4px",
                                  }}
                                />
                              )}
                            </div>
                          ))
                        )}
                      </div>
                    </div>
                  )}

                  {req.view.candidate_alternatives.length > 0 && (
                    <div className="conflict-box">
                      <h4>Conflicting Candidates &amp; Provenance</h4>
                      <div className="table-scroll">
                        <table className="data-table">
                          <thead>
                            <tr>
                              <th>Field</th>
                              <th>Candidate Value</th>
                              <th>Flags</th>
                              <th>Source Segments</th>
                            </tr>
                          </thead>
                          <tbody>
                            {req.view.candidate_alternatives.map((cand, idx) => (
                              <tr key={`${cand.parameter}-${idx}`}>
                                <td className="mono">{cand.parameter}</td>
                                <td className="mono wrap-cell">
                                  {decodeHtmlEntities(cand.escaped_value)}
                                </td>
                                <td>
                                  {cand.flags.map((f) => (
                                    <span key={f} className="badge badge-danger">
                                      {f}
                                    </span>
                                  ))}
                                </td>
                                <td>
                                  <div className="chip-list">
                                    {cand.sources.map((src) => (
                                      <span key={src} className="segment-chip mono" title={src}>
                                        {compactSegmentId(src)}
                                      </span>
                                    ))}
                                  </div>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}

                  {req.status === "pending" && (
                    <div className="approval-actions">
                      <div className="approval-inputs">
                        {req.has_conflicts && (
                          <label className="checkbox-inline">
                            <input
                              type="checkbox"
                              checked={ackChecked}
                              onChange={(e) =>
                                setAckMap((prev) => ({
                                  ...prev,
                                  [req.id]: e.target.checked,
                                }))
                              }
                            />
                            I acknowledge the displayed conflicting candidates and provenance
                          </label>
                        )}
                        {req.view.requires_typed_confirmation &&
                          req.view.typed_confirmation_phrase && (
                            <label className="inline-field small">
                              Tier-3 Confirm ({req.view.typed_confirmation_phrase}):
                              <input
                                type="text"
                                className="mono"
                                placeholder={req.view.typed_confirmation_phrase}
                                value={typedMap[req.id] ?? ""}
                                onChange={(e) =>
                                  setTypedMap((prev) => ({
                                    ...prev,
                                    [req.id]: e.target.value,
                                  }))
                                }
                              />
                            </label>
                          )}
                      </div>
                      <div className="actions-cell">
                        <button
                          type="button"
                          className="btn btn-primary"
                          disabled={busyId === req.id || (req.has_conflicts && !ackChecked)}
                          onClick={() => void handleApprove(req)}
                        >
                          Approve Exact Action Hash
                        </button>
                        <button
                          type="button"
                          className="btn btn-danger"
                          disabled={busyId === req.id}
                          onClick={() => void handleDeny(req)}
                        >
                          Deny
                        </button>
                      </div>
                    </div>
                  )}
                </article>
              );
            })}
          </div>
        )}
      </section>

      <section className="card">
        <h3>Scoped Standing Approvals (Low-Fatigue Policy Rules)</h3>
        <p className="muted small">
          Signed, expiring, amount-capped standing rules auto-allow matching unflagged requests
          only; values carrying any disqualifying or conflict flag NEVER qualify.
        </p>
        <form className="toolbar" onSubmit={(e) => void handleCreateStanding(e)}>
          <input
            type="text"
            value={standingVendor}
            onChange={(e) => setStandingVendor(e.target.value)}
            placeholder="Vendor / Recipient"
          />
          <input
            type="text"
            value={standingMaxAmount}
            onChange={(e) => setStandingMaxAmount(e.target.value)}
            placeholder="Max amount"
          />
          <input
            type="text"
            value={standingDays}
            onChange={(e) => setStandingDays(e.target.value)}
            placeholder="Days"
          />
          <button
            type="submit"
            className="btn btn-primary"
            disabled={busyId === "standing_create"}
          >
            Add Standing Rule
          </button>
        </form>
        {standingApprovals.length > 0 && (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Tool</th>
                  <th>Vendor</th>
                  <th>Cap</th>
                  <th>Expires</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {standingApprovals.map((sa) => (
                  <tr key={sa.id}>
                    <td className="mono">{sa.tool}</td>
                    <td className="mono">{sa.vendor}</td>
                    <td className="mono">
                      {sa.max_amount ?? "none"} {sa.currency ?? ""}
                    </td>
                    <td className="small">{new Date(sa.expires_at).toLocaleDateString()}</td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-sm btn-danger"
                        disabled={busyId === sa.id}
                        onClick={() => void handleRevokeStanding(sa.id)}
                      >
                        Revoke
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
};
