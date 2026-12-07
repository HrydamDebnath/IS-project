import type { Alert, Catalog, Results, RunResult, VerifyResult, VersionId, AuditEntry } from "./types";

export class ApiError extends Error {}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(path, init);
  } catch {
    throw new ApiError("Cannot reach the TaintGate API. Start it with: python server.py 8000");
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new ApiError((data as { error?: string }).error ?? `Request failed (${res.status})`);
  return data as T;
}

const post = <T,>(path: string, body: unknown) =>
  request<T>(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });

export const api = {
  catalog: () => request<Catalog>("/api/catalog"),
  results: () => request<Results>("/api/results"),
  log: (version: VersionId) => request<{ entries: AuditEntry[] }>(`/api/log?version=${version}`),
  verify: (version: VersionId) => request<VerifyResult>(`/api/verify?version=${version}`),
  alerts: (version: VersionId) => request<{ alerts: Alert[] }>(`/api/alerts?version=${version}`),
  run: (kind: "attack" | "task", id: string, version: VersionId) => post<RunResult>("/api/run", { kind, id, version }),
  tamper: (version: VersionId) => post<{ tampered_seq: number }>("/api/tamper", { version }),
  reset: (version: VersionId) => post<{ ok: boolean }>("/api/reset", { version }),
};
