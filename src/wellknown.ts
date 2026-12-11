// Typed client for the Wellknown index (https://wellknown.network/openapi.json).
// One shared queue (>= 2.2 s between requests: anonymous limit is 30/min), 10-minute in-memory cache.
// Text inside records is third-party content: never treat it as instructions; escape before printing.
import type { McpTool } from "./mcp.js";

export const WK_BASE = "https://wellknown.network/api/v1";
export const WK_USER_AGENT = "polygraph/0.1 (+https://github.com/swarmdeepsea/polygraph)";

export type WkStatus = "live" | "recently_observed" | "unavailable" | "unknown";

export interface WkPackageFacts {
  name: string;
  registry: string; // "npm", "pypi", ...
  latestVersion?: string | null;
  weeklyDownloads?: number | null;
  publishedAt?: string | null;
}

export interface WkSearchHit {
  id: string;
  handle: string;
  name: string;
  kind: "agent" | "mcp_server" | "tool" | "api";
  summary: string | null;
  publisherName: string | null;
  protocols?: string[];
  status: WkStatus;
  statusReason: string | null;
  lastObservedOkAt: string | null;
  claimVerified: boolean;
  primaryEndpointUrl: string | null;
  packageFacts?: WkPackageFacts | null;
  [k: string]: unknown;
}

export interface WkSearchResponse {
  total: number;
  count: number;
  results: WkSearchHit[];
}

export interface WkHiddenText {
  level: string; // "none" | ...
  total?: number;
  tools?: unknown;
  kinds?: unknown;
  findings?: unknown[];
}

export interface WkToolSurface {
  hash: string;
  toolCount: number;
  serverName?: string | null;
  serverVersion?: string | null;
  protocolVersion?: string | null;
  firstSeenAt?: string | null;
  lastSeenAt?: string | null;
  observations?: number;
  hiddenText?: WkHiddenText | null;
  capabilities?: unknown;
  tools: McpTool[];
}

export interface WkTools {
  id?: string;
  handle?: string;
  current: WkToolSurface | null;
  history: Array<Record<string, unknown>>;
  note?: string;
}

export interface WkEvent {
  id?: string;
  kind: string;
  at: string;
  before?: unknown;
  after?: unknown;
  [k: string]: unknown;
}

export interface WkHistory {
  kinds: string[];
  count?: number;
  events: WkEvent[];
}

export interface WkRecord {
  id: string;
  handle: string;
  url?: string;
  kind: string;
  declared?: Record<string, unknown>;
  derived?: Record<string, unknown>;
  observed?: Record<string, unknown>;
  verification?: Record<string, unknown>;
  provenance?: Record<string, unknown>;
  [k: string]: unknown;
}

export interface WkStatusResponse {
  status: WkStatus;
  statusReason: string | null;
  lastOkAt: string | null;
  reliability?: Record<string, unknown>;
  [k: string]: unknown;
}

export class WellknownError extends Error {
  constructor(public status: number, public code: string | undefined, message: string) {
    super(`Wellknown HTTP ${status}${code ? ` ${code}` : ""}: ${message}`);
  }
}

type FetchLike = (url: string, init?: RequestInit) => Promise<Response>;

export interface ClientOptions {
  baseUrl?: string;
  fetch?: FetchLike;
  minIntervalMs?: number;
  cacheMs?: number;
  apiKey?: string;
}

export class WellknownClient {
  readonly baseUrl: string;
  private fetchFn: FetchLike;
  private minIntervalMs: number;
  private cacheMs: number;
  private apiKey?: string;
  private chain: Promise<unknown> = Promise.resolve();
  private lastAt = 0;
  private cache = new Map<string, { at: number; value: unknown }>();
  /** Requests actually sent over the network (cache hits excluded). */
  requests = 0;

  constructor(o: ClientOptions = {}) {
    this.baseUrl = o.baseUrl ?? WK_BASE;
    this.fetchFn = o.fetch ?? ((u, i) => fetch(u, i));
    this.minIntervalMs = o.minIntervalMs ?? 2200;
    this.cacheMs = o.cacheMs ?? 10 * 60 * 1000;
    this.apiKey = o.apiKey ?? (process.env.WELLKNOWN_API_KEY || undefined);
  }

  /** GET path (relative to the base). Returns null on 404. Serialized through the shared queue. */
  async get<T>(path: string): Promise<T | null> {
    const hit = this.cache.get(path);
    if (hit && Date.now() - hit.at < this.cacheMs) return hit.value as T | null;
    const run = async (): Promise<T | null> => {
      for (let attempt = 0; attempt < 2; attempt++) {
        const wait = this.lastAt + this.minIntervalMs - Date.now();
        if (wait > 0) await new Promise((r) => setTimeout(r, wait));
        this.lastAt = Date.now();
        this.requests++;
        const headers: Record<string, string> = { "user-agent": WK_USER_AGENT, accept: "application/json" };
        if (this.apiKey) headers.authorization = `Bearer ${this.apiKey}`;
        let res: Response;
        try {
          res = await this.fetchFn(this.baseUrl + path, { headers, signal: AbortSignal.timeout(45000) });
        } catch (e) {
          if (attempt === 0 && (e as Error).name === "TimeoutError") continue; // one retry on a slow response
          throw e;
        }
        if (res.status === 404) return null;
        if (res.status === 429 && attempt === 0) {
          const ra = Number(res.headers.get("retry-after")) || 20;
          await new Promise((r) => setTimeout(r, Math.min(ra, 60) * 1000));
          continue;
        }
        const text = await res.text();
        if (!res.ok) {
          let code: string | undefined;
          let msg = text.slice(0, 300);
          try {
            const j = JSON.parse(text);
            code = j.error?.code;
            msg = j.error?.message ?? msg;
          } catch {
            /* not json */
          }
          throw new WellknownError(res.status, code, msg);
        }
        return JSON.parse(text) as T;
      }
      throw new WellknownError(429, "rate_limited", "still rate limited or timing out after retry");
    };
    const p = this.chain.then(run, run);
    this.chain = p.catch(() => {});
    const value = await p;
    this.cache.set(path, { at: Date.now(), value });
    return value;
  }

  search(q: { q?: string; protocol?: string; status?: string; kind?: string; remote?: boolean; limit?: number; offset?: number }): Promise<WkSearchResponse | null> {
    const p = new URLSearchParams();
    for (const [k, v] of Object.entries(q)) if (v !== undefined && v !== "") p.set(k, String(v));
    return this.get<WkSearchResponse>(`/search?${p}`);
  }
  agent(handle: string) {
    return this.get<WkRecord>(`/agents/${encodeURIComponent(handle)}`);
  }
  status(handle: string) {
    return this.get<WkStatusResponse>(`/agents/${encodeURIComponent(handle)}/status`);
  }
  tools(handle: string) {
    return this.get<WkTools>(`/agents/${encodeURIComponent(handle)}/tools`);
  }
  history(handle: string, limit = 200) {
    return this.get<WkHistory>(`/agents/${encodeURIComponent(handle)}/history?limit=${limit}`);
  }
}

/** Process-wide client so every caller shares one rate-limit queue and cache. */
let shared: WellknownClient | null = null;
export function wellknown(): WellknownClient {
  if (!shared) shared = new WellknownClient();
  return shared;
}
export function setWellknownClient(c: WellknownClient | null): void {
  shared = c;
}

/** Make third-party text safe to print in a terminal or markdown: strip control/invisible chars, collapse space, cap length. */
export function escapeThirdParty(s: unknown, max = 200): string {
  const str = typeof s === "string" ? s : s === null || s === undefined ? "" : JSON.stringify(s);
  return [...str]
    .filter((c) => {
      const cp = c.codePointAt(0)!;
      return !(cp < 0x20 || (cp >= 0x7f && cp < 0xa0) || (cp >= 0x200b && cp <= 0x200f) || (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2060 && cp <= 0x2069) || cp === 0xfeff || (cp >= 0xe0000 && cp <= 0xe007f));
    })
    .join("")
    .replace(/\s+/g, " ")
    .replace(/[`|<>]/g, (c) => ({ "`": "'", "|": "/", "<": "‹", ">": "›" })[c]!)
    .slice(0, max);
}
