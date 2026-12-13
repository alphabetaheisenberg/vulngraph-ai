import cytoscape from "cytoscape";
import { useEffect, useRef, useState } from "react";
import { api } from "./api";

type Data = { from: string; nodes: { ref: string; name?: string; purl?: string; type: string }[]; edges: { source: string; target: string }[] };

export default function Graph({ bomId }: { bomId: string }) {
  const box = useRef<HTMLDivElement>(null);
  const [data, setData] = useState<Data>();
  const [note, setNote] = useState("");

  useEffect(() => {
    if (!data || !box.current) return;
    const cy = cytoscape({
      container: box.current,
      elements: [
        ...data.nodes.map((n) => ({ data: { id: n.ref, label: n.name ?? n.ref, info: n.purl ?? n.ref }, classes: n.type })),
        ...data.edges.map((e) => ({ data: { source: e.source, target: e.target } })),
      ],
      style: [
        { selector: "node", style: { label: "data(label)", color: "#e2e8f0", "background-color": "#6366f1", "font-size": 10 } },
        { selector: ".vulnerability", style: { "background-color": "#f87171", shape: "diamond" } },
        { selector: "edge", style: { width: 1, "line-color": "#475569", "target-arrow-color": "#475569", "target-arrow-shape": "triangle", "curve-style": "bezier" } },
        { selector: ".faded", style: { opacity: 0.15 } },
      ],
      layout: { name: "breadthfirst", directed: true },
    });
    cy.on("tap", "node", (e) => {
      cy.elements().addClass("faded");
      e.target.predecessors().union(e.target).removeClass("faded");
      setNote(e.target.data("info"));
    });
    cy.on("tap", (e) => { if (e.target === cy) cy.elements().removeClass("faded"); });
    return () => cy.destroy();
  }, [data]);

  return (
    <div className="space-y-2 my-3">
      <button onClick={() => api<Data>(`/graph/sbom/${bomId}`).then(setData).catch((e: Error) => setNote(e.message))}>Show dependency graph</button>
      <p>{note}</p>
      {data && <>
        <p>Built from {data.from}. Click a node to highlight what leads to it.</p>
        <div ref={box} className="h-96 rounded border border-slate-700" />
      </>}
    </div>
  );
}
