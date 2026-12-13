import { FormEvent, useState } from "react";
import { api } from "./api";

type Reply = { question: string; answer: string; generated_by: string; filters: string[]; limitations: string[]; citations: { n: number; evidence: string; urls: string[] }[] };
const EXAMPLES = ["Which dependencies have critical vulnerabilities?", "Which vulnerabilities are listed in CISA KEV?", "Which transitive dependencies are vulnerable?"];

export default function Assistant() {
  const [history, setHistory] = useState<Reply[]>([]);
  const [question, setQuestion] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function ask(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const reply = await api<Omit<Reply, "question">>("/assistant/query", { question });
      setHistory((h) => [{ question, ...reply }, ...h]);
      setQuestion("");
    } catch (err) { setError((err as Error).message); }
    setBusy(false);
  }
  return (
    <main>
      <div className="row">{EXAMPLES.map((x) => <button key={x} className="bg-slate-700" onClick={() => setQuestion(x)}>{x}</button>)}</div>
      <form onSubmit={ask}>
        <input className="grow" aria-label="Question" value={question} onChange={(e) => setQuestion(e.target.value)} minLength={3} maxLength={500} required />
        <button disabled={busy}>Ask</button>
      </form>
      <p role="alert" className="HIGH">{error}</p>
      {history.map((r, i) => (
        <article key={history.length - i} className="space-y-2 border-b border-slate-700 pb-4">
          <h2 className="font-semibold">{r.question}</h2>
          <p className="whitespace-pre-wrap">{r.answer}</p>
          <p className="text-slate-400">Worded by {r.generated_by}. Filters: {r.filters.join("; ") || "none"}.</p>
          {r.limitations.map((l) => <p key={l} className="MEDIUM">{l}</p>)}
          {r.citations.map((c) => (
            <p key={c.n} className="text-sm">[{c.n}] {c.evidence}{" "}
              {c.urls.filter((u) => /^https?:/.test(u)).map((u, k) => <a key={u} className="underline mr-2" href={u} target="_blank" rel="noreferrer">source {k + 1}</a>)}
            </p>
          ))}
        </article>
      ))}
    </main>
  );
}
