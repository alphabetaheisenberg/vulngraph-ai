export type Finding = {
  id: string; component: string; relation: string; path: string[] | null; status: string;
  priority: string; score: number; score_max: number; missing: string[];
  breakdown: Record<string, number | null>;
  nvd?: Record<string, { status: string | null; cvss: number | null; cwes: string[]; description: string | null }>;
  sources: { advisory: string; source: string; cvss?: number | null; evidence: string; fixed?: string[]; references: string[] }[];
};
export type Results = {
  last_scan: null | { status: string; error: string | null; unchecked?: { component: string; reason: string }[]; source_errors?: string[] };
  findings: Finding[];
};

export const cvss = (f: Finding) => (f.breakdown.cvss == null ? "unknown" : (f.breakdown.cvss / 4).toFixed(1));
export const kev = (f: Finding) => (f.breakdown.kev == null ? "unknown" : f.breakdown.kev ? "yes" : "no");

export async function api<T>(path: string, body?: object, method = body ? "POST" : "GET"): Promise<T> {
  const token = sessionStorage.getItem("token");
  const plain = body instanceof FormData || body instanceof URLSearchParams;
  const res = await fetch(`/api/v1${path}`, {
    method,
    headers: { ...(token && { Authorization: `Bearer ${token}` }), ...(body && !plain && { "Content-Type": "application/json" }) },
    body: plain ? (body as BodyInit) : body && JSON.stringify(body),
  });
  if (res.status === 401 && token) {
    sessionStorage.clear();
    location.reload();
  }
  const data = await res.json().catch(() => null);
  if (!res.ok) throw new Error(typeof data?.detail === "string" ? data.detail : `Request failed (${res.status})`);
  return data as T;
}
