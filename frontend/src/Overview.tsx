import { useEffect, useState } from "react";
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api } from "./api";

type Count = { name: string; count: number };
type Summary = { applications: number; findings: number; kev: number; transitive: number; priorities: Count[]; ecosystems: Count[]; notes: string[] };

export default function Overview() {
  const [data, setData] = useState<Summary>();
  const [error, setError] = useState("");
  useEffect(() => { api<Summary>("/dashboard/summary").then(setData).catch((e: Error) => setError(e.message)); }, []);
  if (!data) return <main>{error || "Loading"}</main>;
  const chart = (title: string, rows: Count[]) => (
    <section>
      <h2>{title}</h2>
      <ResponsiveContainer width="100%" height={220}>
        <BarChart data={rows}><XAxis dataKey="name" /><YAxis allowDecimals={false} /><Tooltip cursor={false} contentStyle={{ background: "#1e293b" }} /><Bar dataKey="count" fill="#6366f1" /></BarChart>
      </ResponsiveContainer>
    </section>
  );
  return (
    <main>
      <p>{data.applications} applications with SBOMs, {data.findings} findings, {data.kev} in CISA KEV, {data.transitive} in transitive dependencies.</p>
      {chart("Findings by priority", data.priorities)}
      {chart("Findings by ecosystem", data.ecosystems)}
      {data.notes.map((n) => <p key={n} className="MEDIUM">{n}</p>)}
    </main>
  );
}
