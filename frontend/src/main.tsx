import { FormEvent, Fragment, useCallback, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { api, cvss, Finding, kev, Results } from "./api";
import Assistant from "./Assistant";
import Graph from "./Graph";
import Overview from "./Overview";
import "./styles.css";

type App = { id: string; name: string };
type Bom = { id: string; filename: string; uploaded_at: string };

function Login({ done }: { done: () => void }) {
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setBusy(true);
    try {
      const body = new URLSearchParams(new FormData(e.currentTarget) as unknown as Record<string, string>);
      sessionStorage.setItem("token", (await api<{ access_token: string }>("/auth/login", body)).access_token);
      done();
    } catch (err) { setError((err as Error).message); }
    setBusy(false);
  }
  return (
    <main>
      <h1>Sign in to VulnGraph</h1>
      <form onSubmit={submit}>
        <input name="username" type="email" placeholder="Email" required />
        <input name="password" type="password" placeholder="Password" required />
        <button disabled={busy}>Sign in</button>
      </form>
      <p role="alert">{error}</p>
    </main>
  );
}

function Row({ f }: { f: Finding }) {
  const [open, setOpen] = useState(false);
  return (
    <Fragment>
      <tr>
        <td className={f.priority}>{f.priority} ({f.score})</td>
        <td><button aria-expanded={open} onClick={() => setOpen(!open)}>{f.id}</button></td>
        <td>{f.component}<div className="text-slate-400">{f.path?.join(" > ") ?? "path unknown"}</div></td>
        <td>{f.relation}</td><td>{cvss(f)}</td><td>{kev(f)}</td>
        <td>{[...new Set(f.sources.flatMap((s) => s.fixed ?? []))].join(", ") || "unknown"}</td>
      </tr>
      {open && (
        <tr><td colSpan={7}>
          <p>{f.status}. Score {f.score} (up to {f.score_max}). Missing: {f.missing.join(", ") || "nothing"}.</p>
          <p>{Object.entries(f.breakdown).map(([k, v]) => `${k}: ${v ?? "unknown"}`).join(", ")}</p>
          <p>Scores by source: {[...f.sources.map((s) => `${s.source} ${s.cvss ?? "unknown"}`),
            ...Object.values(f.nvd ?? {}).map((n) => `NVD ${n.cvss ?? "unknown"}`)].join(", ")}</p>
          {Object.entries(f.nvd ?? {}).map(([id, n]) => (
            <p key={id}>NVD {id}: status {n.status ?? "unknown"}; weaknesses {n.cwes.join(", ") || "none listed"}. {n.description?.slice(0, 400)}</p>
          ))}
          {!Object.keys(f.nvd ?? {}).length && <p>No NVD record was retrieved for this finding.</p>}
          {f.sources.map((s) => (
            <p key={s.source + s.advisory}>{s.source} {s.advisory}: {s.evidence}{" "}
              {s.references.filter((u) => /^https?:/.test(u)).slice(0, 3).map((u, i) => (
                <a key={u} className="underline mr-2" href={u} target="_blank" rel="noreferrer">source {i + 1}</a>
              ))}
            </p>
          ))}
        </td></tr>
      )}
    </Fragment>
  );
}

function Scans() {
  const [apps, setApps] = useState<App[]>([]);
  const [appId, setAppId] = useState("");
  const [boms, setBoms] = useState<Bom[]>([]);
  const [bomId, setBomId] = useState("");
  const [results, setResults] = useState<Results>();
  const [error, setError] = useState("");
  const run = useCallback((work: () => Promise<unknown>) => {
    setError("");
    work().catch((e: Error) => setError(e.message));
  }, []);
  const loadApps = useCallback(() => run(async () => setApps(await api<App[]>("/applications"))), [run]);
  const loadBoms = useCallback((id: string) => run(async () => {
    const list = await api<Bom[]>(`/sboms?application_id=${id}`);
    setBoms(list);
    setBomId(list[0]?.id ?? "");
  }), [run]);
  const loadResults = useCallback(() => run(async () => setResults(await api<Results>(`/sboms/${bomId}/findings`))), [run, bomId]);

  useEffect(loadApps, [loadApps]);
  useEffect(() => { setBoms([]); setBomId(""); if (appId) loadBoms(appId); }, [appId, loadBoms]);
  useEffect(() => { setResults(undefined); if (bomId) loadResults(); }, [bomId, loadResults]);
  const scanning = ["queued", "running"].includes(results?.last_scan?.status ?? "");
  useEffect(() => {
    if (!scanning) return;
    const timer = setInterval(loadResults, 3000);
    return () => clearInterval(timer);
  }, [scanning, loadResults]);

  function create(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    run(async () => {
      const app = await api<App>("/applications", { name: new FormData(form).get("name") });
      form.reset();
      loadApps();
      setAppId(app.id);
    });
  }
  const upload = (file: File) => run(async () => {
    const body = new FormData();
    body.set("application_id", appId);
    body.set("file", file);
    await api("/sboms/upload", body);
    loadBoms(appId);
  });
  const last = results?.last_scan;

  return (
    <main>
      <form onSubmit={create}>
        <select aria-label="Application" value={appId} onChange={(e) => setAppId(e.target.value)}>
          <option value="">Choose an application</option>
          {apps.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
        </select>
        <input name="name" placeholder="New application name" required />
        <button>Add application</button>
      </form>
      {appId && (
        <div className="row">
          <label>Upload SBOM (JSON) <input type="file" accept=".json" onChange={(e) => {
            const file = e.target.files?.[0];
            if (file) upload(file);
            e.target.value = "";
          }} /></label>
          {boms.length > 0 && (
            <select aria-label="SBOM" value={bomId} onChange={(e) => setBomId(e.target.value)}>
              {boms.map((b) => <option key={b.id} value={b.id}>{b.filename}, {b.uploaded_at.slice(0, 16)}</option>)}
            </select>
          )}
          <button disabled={!bomId || scanning} onClick={() => run(async () => {
            await api(`/sboms/${bomId}/scan`, undefined, "POST");
            loadResults();
          })}>{scanning ? "Scanning" : "Scan"}</button>
        </div>
      )}
      <p role="alert" className="HIGH">{error}</p>
      {bomId && results && (
        <section>
          <p>{last ? `Last scan: ${last.status}. ${last.error ?? ""}` : "Not scanned yet. Press Scan."}</p>
          {last?.source_errors?.map((e) => <p key={e} className="MEDIUM">{e}</p>)}
          {!!last?.unchecked?.length && <p className="MEDIUM">Not checked: {last.unchecked.map((u) => `${u.component} (${u.reason})`).join(", ")}</p>}
          <div className="overflow-x-auto">
            <table>
              <thead><tr>{["Priority", "Vulnerability", "Package and path", "Dependency", "CVSS", "KEV", "Fixed in"].map((h) => <th key={h}>{h}</th>)}</tr></thead>
              <tbody>{results.findings.map((f) => <Row key={f.component + f.id} f={f} />)}</tbody>
            </table>
          </div>
          <Graph key={bomId + last?.status} bomId={bomId} />
          {last?.status === "succeeded" && !results.findings.length && <p>No known matches in the checked packages.</p>}
        </section>
      )}
    </main>
  );
}

function Root() {
  const [signedIn, setSignedIn] = useState(!!sessionStorage.getItem("token"));
  const [tab, setTab] = useState("Overview");
  if (!signedIn) return <Login done={() => setSignedIn(true)} />;
  return (
    <>
      <nav className="row mx-auto max-w-6xl p-4">
        <strong className="mr-auto">VulnGraph</strong>
        {["Overview", "Scans", "Assistant"].map((t) => <button key={t} aria-current={tab === t} className={tab === t ? "" : "bg-slate-700"} onClick={() => setTab(t)}>{t}</button>)}
        <button className="bg-slate-700" onClick={() => { sessionStorage.clear(); location.reload(); }}>Sign out</button>
      </nav>
      {tab === "Overview" ? <Overview /> : tab === "Scans" ? <Scans /> : <Assistant />}
    </>
  );
}

createRoot(document.getElementById("root")!).render(<Root />);
