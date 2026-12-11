// Wellknown context for a check: the index record, observed tool surface and event history of the target.
import { type WkHistory, type WkPackageFacts, type WkRecord, type WkSearchHit, type WkStatus, type WkTools, type WellknownClient, escapeThirdParty, wellknown } from "./wellknown.js";

export interface WkFacts {
  handle: string;
  name: string | null;
  status: WkStatus | string | null;
  statusReason: string | null;
  lastObservedOkAt: string | null;
  claimVerified: boolean | null;
  publisherName: string | null;
  packageFacts: WkPackageFacts | null;
  primaryEndpointUrl: string | null;
}

export interface WkContext {
  /** how the record was found: by explicit handle, by searching for the package/host, or not at all */
  lookup: "handle" | "search" | "none";
  query: string | null;
  facts: WkFacts | null;
  tools: WkTools | null;
  history: WkHistory | null;
  error?: string;
}

const str = (v: unknown): string | null => (typeof v === "string" ? v : null);

/** Facts from a full record (preferred) or a search hit. Strings stay raw here; escape when printing. */
export function factsFromRecord(rec: WkRecord, hit?: WkSearchHit | null, status?: { lastOkAt?: string | null } | null): WkFacts {
  const declared = (rec.declared ?? {}) as Record<string, any>;
  const observed = (rec.observed ?? {}) as Record<string, any>;
  const verification = (rec.verification ?? {}) as Record<string, any>;
  const endpoints: Array<{ url?: string; probeable?: boolean }> = Array.isArray(declared.endpoints) ? declared.endpoints : [];
  const facts = Array.isArray(observed.endpointFacts) ? observed.endpointFacts : [];
  const remote =
    hit?.primaryEndpointUrl ??
    endpoints.find((e) => typeof e.url === "string" && /^https?:\/\//.test(e.url) && e.probeable !== false)?.url ??
    str(facts[0]?.url);
  const pkg = (observed.package ?? hit?.packageFacts ?? null) as WkPackageFacts | null;
  return {
    handle: rec.handle,
    name: str(declared.name) ?? hit?.name ?? null,
    status: str(observed.status) ?? hit?.status ?? null,
    statusReason: str(observed.statusReason) ?? hit?.statusReason ?? null,
    lastObservedOkAt: status?.lastOkAt ?? hit?.lastObservedOkAt ?? null,
    claimVerified: typeof verification.claimed === "boolean" ? verification.claimed : (hit?.claimVerified ?? null),
    publisherName: str(declared.publisher?.name) ?? hit?.publisherName ?? null,
    packageFacts: pkg && pkg.name ? pkg : null,
    primaryEndpointUrl: remote ?? null,
  };
}

/** Fetch record, status, tools and history for a handle (4 requests, cached). */
export async function contextForHandle(handle: string, wk: WellknownClient = wellknown(), lookup: WkContext["lookup"] = "handle", query: string | null = null): Promise<WkContext> {
  const rec = await wk.agent(handle);
  if (!rec) return { lookup: "none", query: query ?? handle, facts: null, tools: null, history: null, error: `handle ${escapeThirdParty(handle, 80)} not found` };
  const status = await wk.status(handle).catch(() => null);
  const tools = await wk.tools(handle).catch(() => null);
  const history = await wk.history(handle).catch(() => null);
  return { lookup, query, facts: factsFromRecord(rec, null, status), tools, history };
}

/** For npm:/URL targets: search the index for the package name or host and attach the matching record. */
export async function contextForTarget(kind: "npm" | "http", key: string, wk: WellknownClient = wellknown()): Promise<WkContext> {
  try {
    const q = kind === "npm" ? key.replace(/^@/, "").replace(/\//g, " ") : new URL(key).host;
    const res = await wk.search({ q, protocol: "mcp", limit: 20 });
    const hit = res?.results.find((h) =>
      kind === "npm" ? h.packageFacts?.name === key : !!h.primaryEndpointUrl && sameEndpoint(h.primaryEndpointUrl, key),
    );
    if (!hit) return { lookup: "none", query: q, facts: null, tools: null, history: null };
    return await contextForHandle(hit.handle, wk, "search", q);
  } catch (e) {
    return { lookup: "none", query: key, facts: null, tools: null, history: null, error: (e as Error).message };
  }
}

function sameEndpoint(a: string, b: string): boolean {
  try {
    const x = new URL(a);
    const y = new URL(b);
    return x.host === y.host && x.pathname.replace(/\/$/, "") === y.pathname.replace(/\/$/, "");
  } catch {
    return false;
  }
}

/** Event counts by kind within the last `days` days. */
export function historyCounts(history: WkHistory | null, days = 30, now = Date.now()): Record<string, number> {
  const out: Record<string, number> = {};
  for (const e of history?.events ?? []) {
    const t = Date.parse(e.at);
    if (!Number.isFinite(t) || now - t > days * 86400_000) continue;
    out[e.kind] = (out[e.kind] ?? 0) + 1;
  }
  return out;
}
