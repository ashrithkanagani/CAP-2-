import React, { useMemo, useState } from "react";
import type { ProvenanceGraphExport, ProvenanceNode } from "../api/types";

interface Props {
  graph: ProvenanceGraphExport | null;
  mermaid: string | null;
}

interface PositionedNode {
  node: ProvenanceNode;
  layer: number;
  x: number;
  y: number;
}

function nodeFill(node: ProvenanceNode): string {
  if (node.label.representation_flags.length > 0) return "#7f1d1d";
  switch (node.label.integrity.kind) {
    case "trusted_system":
    case "trusted_user":
      return "#1e3a8a";
    case "endorsed":
      return "#14532d";
    default:
      return "#78350f";
  }
}

function nodeStroke(node: ProvenanceNode): string {
  if (node.label.representation_flags.length > 0) return "#f87171";
  switch (node.label.integrity.kind) {
    case "trusted_system":
    case "trusted_user":
      return "#60a5fa";
    case "endorsed":
      return "#4ade80";
    default:
      return "#fbbf24";
  }
}

function influenceBits(node: ProvenanceNode): number {
  const items = node.label.influence ?? [];
  const byId = new Map<string, number>();
  for (const item of items) {
    const prev = byId.get(item.selection_id) ?? 0;
    if (item.bits > prev) byId.set(item.selection_id, item.bits);
  }
  let total = 0;
  for (const b of byId.values()) total += b;
  return total;
}

export const ProvenanceGraphView: React.FC<Props> = ({ graph, mermaid }) => {
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);

  const layout = useMemo(() => {
    if (!graph || graph.nodes.length === 0) {
      return { items: [] as PositionedNode[], byId: new Map<string, PositionedNode>(), width: 800, height: 300 };
    }

    const nodeMap = new Map<string, ProvenanceNode>();
    for (const n of graph.nodes) nodeMap.set(n.node_id, n);

    const depths = new Map<string, number>();
    const calcDepth = (id: string, seen: Set<string>): number => {
      if (depths.has(id)) return depths.get(id) ?? 0;
      if (seen.has(id)) return 0;
      seen.add(id);
      const n = nodeMap.get(id);
      if (!n || n.parent_ids.length === 0) {
        depths.set(id, 0);
        return 0;
      }
      const d = 1 + Math.max(...n.parent_ids.map((pid) => calcDepth(pid, seen)));
      depths.set(id, d);
      return d;
    };

    for (const n of graph.nodes) calcDepth(n.node_id, new Set<string>());

    const layers = new Map<number, ProvenanceNode[]>();
    let maxLayer = 0;
    for (const n of graph.nodes) {
      const layer = depths.get(n.node_id) ?? 0;
      if (layer > maxLayer) maxLayer = layer;
      const list = layers.get(layer) ?? [];
      list.push(n);
      layers.set(layer, list);
    }

    const colWidth = 220;
    const rowHeight = 76;
    const items: PositionedNode[] = [];
    const byId = new Map<string, PositionedNode>();
    let maxRows = 1;

    for (let layer = 0; layer <= maxLayer; layer += 1) {
      const list = layers.get(layer) ?? [];
      if (list.length > maxRows) maxRows = list.length;
      list.forEach((node, idx) => {
        const pos: PositionedNode = {
          node,
          layer,
          x: 24 + layer * colWidth,
          y: 24 + idx * rowHeight,
        };
        items.push(pos);
        byId.set(node.node_id, pos);
      });
    }

    return {
      items,
      byId,
      width: Math.max(760, (maxLayer + 1) * colWidth + 40),
      height: Math.max(320, maxRows * rowHeight + 48),
    };
  }, [graph]);

  if (!graph || graph.nodes.length === 0) {
    return (
      <section className="card">
        <h2>2. Provenance DAG</h2>
        <p className="muted">
          Inspect a document or run the agent from the File Inspection tab to populate the provenance DAG.
        </p>
      </section>
    );
  }

  const activeNode =
    layout.items.find((i) => i.node.node_id === selectedNodeId)?.node ??
    layout.items[layout.items.length - 1]?.node ??
    null;

  return (
    <div className="panel-grid">
      <section className="card">
        <div className="card-header">
          <h2>2. Provenance DAG ({graph.nodes.length} nodes, {graph.edges.length} edges)</h2>
          <div className="legend-row">
            <span className="legend-chip legend-trusted">Trusted</span>
            <span className="legend-chip legend-endorsed">Endorsed</span>
            <span className="legend-chip legend-untrusted">Untrusted</span>
            <span className="legend-chip legend-flagged">Flagged (Hidden/Conflict)</span>
          </div>
        </div>

        <div className="svg-scroll">
          <svg width={layout.width} height={layout.height} className="dag-svg">
            <defs>
              <marker
                id="arrow"
                viewBox="0 0 10 10"
                refX="9"
                refY="5"
                markerWidth="6"
                markerHeight="6"
                orient="auto-start-reverse"
              >
                <path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b" />
              </marker>
            </defs>
            {graph.edges.map((edge) => {
              const from = layout.byId.get(edge.parent_id);
              const to = layout.byId.get(edge.child_id);
              if (!from || !to) return null;
              return (
                <line
                  key={`${edge.parent_id}->${edge.child_id}`}
                  x1={from.x + 176}
                  y1={from.y + 26}
                  x2={to.x}
                  y2={to.y + 26}
                  stroke="#64748b"
                  strokeWidth={1.5}
                  markerEnd="url(#arrow)"
                />
              );
            })}
            {layout.items.map(({ node, x, y }) => {
              const isSelected = activeNode?.node_id === node.node_id;
              return (
                <g
                  key={node.node_id}
                  transform={`translate(${x}, ${y})`}
                  onClick={() => setSelectedNodeId(node.node_id)}
                  style={{ cursor: "pointer" }}
                >
                  <rect
                    width={176}
                    height={52}
                    rx={8}
                    fill={nodeFill(node)}
                    stroke={isSelected ? "#ffffff" : nodeStroke(node)}
                    strokeWidth={isSelected ? 2.5 : 1.5}
                  />
                  <text x={10} y={20} fill="#f8fafc" fontSize={11} fontWeight={700}>
                    {node.operation.slice(0, 24)}
                  </text>
                  <text x={10} y={38} fill="#cbd5e1" fontSize={10}>
                    {node.label.integrity.kind} · {influenceBits(node)}b ·{" "}
                    {node.label.perceptual_status ?? "verified"}
                    {node.label.representation_flags.length > 0
                      ? ` [${node.label.representation_flags.length}f]`
                      : ""}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>
      </section>

      {activeNode && (
        <section className="card two-col">
          <div>
            <h3>Selected Node Details</h3>
            <dl className="kv-list">
              <dt>Node ID</dt>
              <dd className="mono">{activeNode.node_id}</dd>
              <dt>Operation</dt>
              <dd>{activeNode.operation}</dd>
              <dt>Integrity</dt>
              <dd>
                {activeNode.label.integrity.kind}
                {activeNode.label.integrity.endorser_id
                  ? ` (endorser=${activeNode.label.integrity.endorser_id})`
                  : ""}
              </dd>
              <dt>Confidentiality Level</dt>
              <dd>{activeNode.label.confidentiality}</dd>
              <dt>Representation Flags</dt>
              <dd>
                {activeNode.label.representation_flags.length > 0
                  ? activeNode.label.representation_flags.join(", ")
                  : "none"}
              </dd>
              <dt>Perceptual Status</dt>
              <dd>{activeNode.label.perceptual_status ?? "verified"}</dd>
              <dt>Selection Influence</dt>
              <dd className="mono">{influenceBits(activeNode)} bits</dd>
              <dt>Sources</dt>
              <dd className="mono small">{activeNode.label.source_set.join(", ") || "none"}</dd>
              <dt>Preview</dt>
              <dd className="mono small">{activeNode.value_preview}</dd>
            </dl>
          </div>
          {mermaid && (
            <div>
              <h3>Mermaid Export</h3>
              <pre className="code-box">{mermaid}</pre>
            </div>
          )}
        </section>
      )}
    </div>
  );
};
