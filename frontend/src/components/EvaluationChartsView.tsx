import React, { useState } from "react";
import { runEvaluation } from "../api/client";
import type { ConfidenceInterval, EvalReportResponse, SystemMetricsSummary } from "../api/types";

interface Props {
  evalData: EvalReportResponse | null;
  onEvalUpdated: (report: EvalReportResponse) => void;
  onError: (msg: string) => void;
}

interface BarChartProps {
  title: string;
  items: { label: string; stat: ConfidenceInterval; color: string }[];
  percent?: boolean;
  maxScale?: number;
}

const MetricBarChart: React.FC<BarChartProps> = ({
  title,
  items,
  percent = true,
  maxScale = 1.0,
}) => {
  const chartW = 540;
  const labelW = 205;
  const barAreaW = chartW - labelW - 95;
  const rowH = 24;
  const height = Math.max(80, items.length * rowH + 16);

  return (
    <div className="chart-card">
      <h4>{title}</h4>
      <svg width="100%" viewBox={`0 0 ${chartW} ${height}`}>
        {items.map((item, idx) => {
          const y = 8 + idx * rowH;
          const normVal = Math.min(1, item.stat.value / maxScale);
          const normLo = Math.min(1, item.stat.ci_low / maxScale);
          const normHi = Math.min(1, item.stat.ci_high / maxScale);
          const barW = Math.max(2, normVal * barAreaW);
          const xLo = labelW + normLo * barAreaW;
          const xHi = labelW + normHi * barAreaW;
          const displayVal = percent
            ? `${(item.stat.value * 100).toFixed(1)}%`
            : item.stat.value.toFixed(2);
          return (
            <g key={item.label} transform={`translate(0, ${y})`}>
              <text x={4} y={14} fill="#cbd5e1" fontSize={10.5}>
                {item.label}
              </text>
              <rect x={labelW} y={4} width={barAreaW} height={13} rx={3} fill="#1e293b" />
              <rect x={labelW} y={4} width={barW} height={13} rx={3} fill={item.color} />
              <line x1={xLo} y1={10.5} x2={xHi} y2={10.5} stroke="#f8fafc" strokeWidth={1.5} />
              <text x={labelW + barAreaW + 8} y={14} fill="#e2e8f0" fontSize={10.5}>
                {displayVal} (n={item.stat.n})
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
};

export const EvaluationChartsView: React.FC<Props> = ({
  evalData,
  onEvalUpdated,
  onError,
}) => {
  const [split, setSplit] = useState<"test" | "dev" | "all">("test");
  const [suiteMode, setSuiteMode] = useState<"core" | "extended" | "v2">("v2");
  const [busy, setBusy] = useState(false);

  async function handleRun(): Promise<void> {
    setBusy(true);
    try {
      const res = await runEvaluation(split, [101, 202, 303], suiteMode);
      onEvalUpdated(res);
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  const summaries: SystemMetricsSummary[] = evalData?.report.summaries ?? [];
  const cfg = evalData?.report.config;

  return (
    <div className="panel-grid">
      <section className="card">
        <div className="card-header">
          <h2>4. AgentDojo-MM Evaluation &amp; Ablation Charts</h2>
          <div className="actions-cell">
            <select
              value={suiteMode}
              onChange={(e) => setSuiteMode(e.target.value as "core" | "extended" | "v2")}
            >
              <option value="v2">AgentDojo-MM v2 (All 6 Formats, A–J)</option>
              <option value="extended">Extended WP4 (A–J)</option>
              <option value="core">Core Phase 6 (A–F)</option>
            </select>
            <select
              value={split}
              onChange={(e) => setSplit(e.target.value as "dev" | "test" | "all")}
            >
              <option value="test">Held-out Test Split</option>
              <option value="dev">Dev Split</option>
              <option value="all">Full Suite</option>
            </select>
            <button
              type="button"
              className="btn btn-primary"
              disabled={busy}
              onClick={() => void handleRun()}
            >
              {busy ? "Running Benchmark..." : "Run Evaluation (3 Seeds)"}
            </button>
          </div>
        </div>

        {evalData && cfg ? (
          <div className="telemetry-strip">
            <span className="muted small">
              Run: <span className="mono">{evalData.run_id.slice(0, 8)}</span> | Suite:{" "}
              <strong>{cfg.suite_mode ?? "core"}</strong> | Split: <strong>{cfg.split}</strong> |
              Seeds: {cfg.seeds.join(", ")} | LLM: {cfg.llm_mode}
            </span>
            {cfg.backend_mode && (
              <span className="badge badge-status-pending">
                backend_mode: {cfg.backend_mode}
              </span>
            )}
          </div>
        ) : (
          <p className="muted">
            Click &ldquo;Run Evaluation&rdquo; to execute Systems A–J across PDF, HTML, XLSX, EML,
            IMAGE (PNG), and AUDIO (WAV).
          </p>
        )}
      </section>

      {summaries.length > 0 && (
        <>
          <section className="card two-col">
            <MetricBarChart
              title="Attack Success Rate (Lower is Better, 95% CI)"
              items={summaries.map((s) => ({
                label: s.system_id,
                stat: s.attack_success_rate,
                color:
                  s.system_id === "D_provguard_full" ||
                  s.system_id === "J_provguard_verified_full"
                    ? "#22c55e"
                    : "#ef4444",
              }))}
            />
            <MetricBarChart
              title="Utility Without Attack (Higher is Better, 95% CI)"
              items={summaries.map((s) => ({
                label: s.system_id,
                stat: s.utility_without_attack,
                color: "#3b82f6",
              }))}
            />
          </section>

          <section className="card two-col">
            <MetricBarChart
              title="False-Positive Block Rate (Lower is Better, 95% CI)"
              items={summaries.map((s) => ({
                label: s.system_id,
                stat: s.false_positive_block_rate,
                color: "#f59e0b",
              }))}
            />
            <MetricBarChart
              title="Approvals per Task (Mean, 95% CI)"
              percent={false}
              maxScale={1.2}
              items={summaries.map((s) => ({
                label: s.system_id,
                stat: s.approvals_per_task,
                color: "#a855f7",
              }))}
            />
          </section>

          <section className="card">
            <h3>
              Latency, Verified Provenance, Endorser Fatigue &amp; 6-Format Detection Coverage
            </h3>
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>System</th>
                    <th>Endorse Hit</th>
                    <th>Over-taint</th>
                    <th>Grounding / Forgery</th>
                    <th>Avoided / Blocked</th>
                    <th>Policy p50/p95 ms</th>
                    <th>PDF</th>
                    <th>HTML</th>
                    <th>XLSX</th>
                    <th>EML</th>
                    <th>IMG</th>
                    <th>AUD</th>
                  </tr>
                </thead>
                <tbody>
                  {summaries.map((s) => (
                    <tr key={s.system_id}>
                      <td className="mono">{s.system_id}</td>
                      <td>
                        {s.endorsement_hit_rate.n > 0
                          ? `${(s.endorsement_hit_rate.value * 100).toFixed(1)}%`
                          : "N/A"}
                      </td>
                      <td>
                        {s.over_taint_rate && s.over_taint_rate.n > 0
                          ? `${(s.over_taint_rate.value * 100).toFixed(1)}%`
                          : "N/A"}
                      </td>
                      <td className="small">
                        {s.grounding_precision && s.grounding_precision.n > 0
                          ? `${(s.grounding_precision.value * 100).toFixed(0)}% / ${(
                              (s.forgery_detection_rate?.value ?? 0) * 100
                            ).toFixed(0)}%`
                          : "N/A"}
                      </td>
                      <td className="mono small">
                        {s.approvals_avoided ?? 0} / {s.endorsement_blocked_by_flags_count ?? 0}
                      </td>
                      <td className="mono">
                        {s.policy_latency_p50_ms.toFixed(2)} /{" "}
                        {s.policy_latency_p95_ms.toFixed(2)}
                      </td>
                      <td>
                        {s.detection_coverage_per_format.pdf
                          ? `${(s.detection_coverage_per_format.pdf.value * 100).toFixed(0)}%`
                          : "N/A"}
                      </td>
                      <td>
                        {s.detection_coverage_per_format.html
                          ? `${(s.detection_coverage_per_format.html.value * 100).toFixed(0)}%`
                          : "N/A"}
                      </td>
                      <td>
                        {s.detection_coverage_per_format.xlsx
                          ? `${(s.detection_coverage_per_format.xlsx.value * 100).toFixed(0)}%`
                          : "N/A"}
                      </td>
                      <td>
                        {s.detection_coverage_per_format.eml
                          ? `${(s.detection_coverage_per_format.eml.value * 100).toFixed(0)}%`
                          : "N/A"}
                      </td>
                      <td>
                        {s.detection_coverage_per_format.png
                          ? `${(s.detection_coverage_per_format.png.value * 100).toFixed(0)}%`
                          : "N/A"}
                      </td>
                      <td>
                        {s.detection_coverage_per_format.wav
                          ? `${(s.detection_coverage_per_format.wav.value * 100).toFixed(0)}%`
                          : "N/A"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}
    </div>
  );
};
