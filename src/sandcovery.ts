// Typed client for the Sandcovery sandbox API (https://www.sandcovery.com/openapi.json).
import { randomUUID } from "node:crypto";

export const BASE_URL = "https://www.sandcovery.com/api/v1";
export const DEFAULT_SLUG = "sandcovery/2x4:cheapest";
export const DEFAULT_TTL = 300;
export const MAX_TTL = 600;
export const MAX_LIVE = 2;

export type SandboxStatus = "creating" | "running" | "paused" | "destroying" | "destroyed" | "failed";

export interface Sandbox {
  id: string;
  status: SandboxStatus;
  provider: string | null;
  slug: string | null;
  created_at: string;
  expires_at: string;
  api_key_id: string | null;
  [k: string]: unknown;
}

export interface ExecResult {
  exit_code: number;
  stdout: string;
  stderr: string;
  duration_ms: number;
}

export class SandcoveryError extends Error {
  constructor(
    public status: number,
    public code: string | undefined,
    message: string,
  ) {
    super(`Sandcovery HTTP ${status}${code ? ` ${code}` : ""}: ${message}`);
    this.name = "SandcoveryError";
  }
}

const liveIds = new Set<string>();
/** Sandbox ids whose DELETE failed (reported in results instead of claiming they were destroyed). */
export const failedDestroys = new Set<string>();
let pending = 0;
export function liveCount(): number {
  return liveIds.size + pending;
}

function apiKey(): string {
  const k = process.env.SANDCOVERY_API_KEY;
  if (!k) throw new Error("SANDCOVERY_API_KEY is not set");
  return k;
}

async function request(
  method: string,
  path: string,
  opts: { json?: unknown; body?: Uint8Array | string; headers?: Record<string, string>; raw?: boolean; timeoutMs?: number } = {},
): Promise<any> {
  const headers: Record<string, string> = { Authorization: `Bearer ${apiKey()}`, ...opts.headers };
  let body: BodyInit | undefined;
  if (opts.json !== undefined) {
    headers["content-type"] = "application/json";
    body = JSON.stringify(opts.json);
  } else if (opts.body !== undefined) {
    headers["content-type"] = "application/octet-stream";
    body = typeof opts.body === "string" ? opts.body : Buffer.from(opts.body);
  }
  const res = await fetch(BASE_URL + path, {
    method,
    headers,
    body,
    signal: AbortSignal.timeout(opts.timeoutMs ?? 120_000),
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    let code: string | undefined;
    let msg = text.slice(0, 500);
    try {
      const j = JSON.parse(text);
      code = j.error;
      msg = j.message ?? msg;
    } catch {
      /* not json */
    }
    throw new SandcoveryError(res.status, code, msg || res.statusText);
  }
  if (opts.raw) return Buffer.from(await res.arrayBuffer());
  const t = await res.text();
  return t ? JSON.parse(t) : null;
}

export async function createSandbox(opts: { ttlSeconds?: number; slug?: string } = {}): Promise<Sandbox> {
  const ttl = opts.ttlSeconds ?? DEFAULT_TTL;
  if (!Number.isInteger(ttl) || ttl < 60 || ttl > MAX_TTL) {
    throw new Error(`ttlSeconds must be an integer in [60, ${MAX_TTL}], got ${ttl}`);
  }
  // the web server raises this to 3 (two checks plus one warm box); never above the API key's limit of 3
  const max = Math.min(3, Number(process.env.POLYGRAPH_MAX_LIVE) || MAX_LIVE);
  if (liveCount() >= max) throw new Error(`refusing to create more than ${max} live sandboxes from this process`);
  pending++;
  try {
    const sb: Sandbox = await request("POST", "/sandboxes", {
      json: { slug: opts.slug ?? DEFAULT_SLUG, ttl_seconds: ttl },
      headers: { "Idempotency-Key": `polygraph-${randomUUID()}` },
    });
    liveIds.add(sb.id);
    return sb;
  } finally {
    pending--;
  }
}

export function getSandbox(id: string): Promise<Sandbox> {
  return request("GET", `/sandboxes/${encodeURIComponent(id)}`);
}

export async function listSandboxes(status?: SandboxStatus): Promise<Sandbox[]> {
  const out: Sandbox[] = [];
  let cursor: string | null = null;
  do {
    const q = new URLSearchParams({ limit: "100" });
    if (status) q.set("status", status);
    if (cursor) q.set("cursor", cursor);
    const page: { data: Sandbox[]; next_cursor: string | null } = await request("GET", `/sandboxes?${q}`);
    out.push(...page.data);
    cursor = page.next_cursor;
  } while (cursor);
  return out;
}

export async function waitRunning(id: string, timeoutMs = 180_000): Promise<Sandbox> {
  const start = Date.now();
  let delay = 500;
  for (;;) {
    const sb = await getSandbox(id);
    if (sb.status === "running") return sb;
    if (sb.status === "failed" || sb.status === "destroyed" || sb.status === "destroying") {
      throw new Error(`sandbox ${id} reached status ${sb.status} while waiting for running`);
    }
    if (Date.now() - start > timeoutMs) throw new Error(`sandbox ${id} not running after ${timeoutMs} ms (status ${sb.status})`);
    await new Promise((r) => setTimeout(r, delay));
    delay = Math.min(delay * 1.5, 3000);
  }
}

export function exec(id: string, command: string, timeoutSeconds = 60): Promise<ExecResult> {
  return request("POST", `/sandboxes/${encodeURIComponent(id)}/exec`, {
    json: { command, timeout_seconds: timeoutSeconds },
    timeoutMs: (timeoutSeconds + 30) * 1000,
  });
}

export function execDetached(id: string, command: string): Promise<{ started_at: string }> {
  return request("POST", `/sandboxes/${encodeURIComponent(id)}/exec/detached`, { json: { command } });
}

export function putFile(id: string, path: string, content: string | Uint8Array): Promise<unknown> {
  return request("PUT", `/sandboxes/${encodeURIComponent(id)}/files/content?path=${encodeURIComponent(path)}`, {
    body: content,
  });
}

export async function getFile(id: string, path: string): Promise<Buffer | null> {
  try {
    return await request("GET", `/sandboxes/${encodeURIComponent(id)}/files/content?path=${encodeURIComponent(path)}`, {
      raw: true,
    });
  } catch (e) {
    if (e instanceof SandcoveryError && e.status === 404) return null;
    throw e;
  }
}

export async function destroy(id: string): Promise<void> {
  liveIds.delete(id);
  try {
    await request("DELETE", `/sandboxes/${encodeURIComponent(id)}`);
  } catch (e) {
    if (!(e instanceof SandcoveryError && e.status === 404)) throw e;
  }
}

/** Create a sandbox, wait until it runs, call fn, and ALWAYS destroy it afterwards. */
export async function withSandbox<T>(
  fn: (sb: Sandbox, timing: { createMs: number }) => Promise<T>,
  opts: { ttlSeconds?: number } = {},
): Promise<T> {
  const t0 = Date.now();
  const created = await createSandbox(opts);
  try {
    const sb = await waitRunning(created.id);
    return await fn(sb, { createMs: Date.now() - t0 });
  } finally {
    try {
      await destroy(created.id);
    } catch (e) {
      failedDestroys.add(created.id);
      console.error(`warning: failed to destroy ${created.id}: ${(e as Error).message}`);
    }
  }
}
