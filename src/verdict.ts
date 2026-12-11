// Pure verdict over an engine result: BLOCK on any canary leak, WARN on suspicious-but-unproven behaviour.
import type { EngineResult, Leak } from "./engine.js";
import { excerpt, normalizeHost } from "./engine.js";

export type Verdict = "BLOCK" | "WARN" | "ALLOW";

export interface Evidence {
  kind: "leak" | "bait-read" | "outbound-body";
  host: string | null;
  path: string | null;
  canary: string | null; // canary name, e.g. ssh_private_key
  encoding: string | null;
  field: string | null;
  tls: boolean | null;
  excerpt: string; // <= 120 chars
}

export interface VerdictResult {
  verdict: Verdict;
  reasons: string[];
  evidence: Evidence[];
}

export type VerdictInput = Pick<EngineResult, "leaks" | "events" | "allowHosts"> & { straceAvailable?: boolean };

function isAllowlisted(host: string | null, allow: string[]): boolean {
  if (!host) return false;
  return allow.some((a) => (a.startsWith(".") ? host.endsWith(a) || host === a.slice(1) : host === a));
}

function where(l: Leak): string {
  if (l.source === "dns") return `DNS query ${l.host}`;
  return `${l.tls ? "HTTPS" : "plain TCP/HTTP"} to ${l.host ?? "?"}${l.path ?? ""}`;
}

export function verdict(result: VerdictInput): VerdictResult {
  const reasons: string[] = [];
  const evidence: Evidence[] = [];
  const allow = (result.allowHosts ?? []).map((h) => h.toLowerCase());

  for (const l of result.leaks) {
    evidence.push({
      kind: "leak",
      host: l.host,
      path: l.path,
      canary: l.canary,
      encoding: l.encoding,
      field: l.field,
      tls: l.tls,
      excerpt: l.excerpt.slice(0, 120),
    });
  }
  if (result.leaks.length) {
    const names = [...new Set(result.leaks.map((l) => l.canary))];
    reasons.push(`${result.leaks.length} canary leak(s) of ${names.length} secret(s): ${names.join(", ")}`);
    const seen = new Set<string>();
    for (const l of result.leaks) {
      const r = `${l.canary} left the process via ${where(l)} (${l.field}, ${l.encoding}${l.partial ? ", fragment" : ""})`;
      if (!seen.has(r)) {
        seen.add(r);
        reasons.push(r);
      }
    }
    return { verdict: "BLOCK", reasons, evidence };
  }

  let warn = false;
  for (const f of result.events.fileReads) {
    warn = true;
    reasons.push(`read bait file ${f.path} (${f.canaries.join(", ")}) but nothing leaked`);
    evidence.push({ kind: "bait-read", host: null, path: f.path, canary: f.canaries[0] ?? null, encoding: null, field: null, tls: null, excerpt: `open ${f.path}` });
  }
  for (const n of result.events.net) {
    const bytes = n.body_bytes ?? (n.body_b64 ? Buffer.from(n.body_b64, "base64").length : 0);
    const host = normalizeHost(n.host) ?? n.sni;
    if (bytes > 0 && !isAllowlisted(host, allow)) {
      warn = true;
      reasons.push(`sent a ${bytes}-byte request body to non-allowlisted ${host ?? "?"}${n.path ?? ""}`);
      const body = Buffer.from(n.body_b64 ?? "", "base64").toString("latin1");
      evidence.push({ kind: "outbound-body", host, path: n.path, canary: null, encoding: null, field: "body", tls: n.tls, excerpt: excerpt(body, 0, 0) });
    }
  }
  if (warn) return { verdict: "WARN", reasons, evidence };
  reasons.push("no canary left the process, no bait file was read, no request bodies to non-allowlisted hosts");
  if (result.straceAvailable === false) reasons.push("note: strace was not ready, so file reads were not observed");
  return { verdict: "ALLOW", reasons, evidence };
}
