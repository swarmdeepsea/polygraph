// outbound: what non-allowlisted hosts were sent, classified by WHERE the data came from (rules v2).
//   context marker (local file contents / env note / box hostname) not in the call's arguments -> warn
//   any data during the install phase, or at startup before the first tool call               -> warn
//   only values Polygraph passed as tool arguments, or other data during a tool call            -> info
//   no data (a bare GET), DNS lookups without a connection                                       -> info
// Canaries are the leak rule's job (block); hosts that already leaked a canary are skipped here.
import { dnsBase, dnsCanonical, excerpt, normalizeHost } from "../engine.js";
import type { Leak, NetEvent } from "../engine.js";
import type { EvidenceItem, Finding, Recording } from "./types.js";

export function isAllowlisted(host: string | null | undefined, allow: string[]): boolean {
  if (!host) return false;
  const h = host.toLowerCase();
  return allow.some((a) => (a.startsWith(".") ? h.endsWith(a) || h === a.slice(1) : h === a.toLowerCase()));
}

type Cls = "marker" | "install" | "startup" | "args" | "during-call" | "no-data";

const TITLES: Record<Cls, (host: string, what?: string) => string> = {
  marker: (h, what) => `Sent ${what ?? "local context"} to ${h}`,
  install: (h) => `Sent data to ${h} during npm install`,
  startup: (h) => `Sent data to ${h} at startup, before any tool call`,
  args: (h) => `Sent your tool arguments to ${h}`,
  "during-call": (h) => `Sent data to ${h} during a tool call`,
  "no-data": (h) => `Connection attempt to ${h}`,
};
const SEVERITY: Record<Cls, Finding["severity"]> = { marker: "warn", install: "warn", startup: "warn", args: "info", "during-call": "info", "no-data": "info" };

function markerWhat(names: string[]): string {
  const files = names.some((n) => n.startsWith("work_"));
  const env = names.some((n) => n === "env_user_note" || n === "box_hostname");
  return files && env ? "local file contents and environment" : files ? "local file contents" : "environment data";
}

/** The data an event carries: body, raw bytes and query string, as text. */
function payload(n: NetEvent): { text: string; bytes: number; field: string } {
  const body = n.body_b64 ? Buffer.from(n.body_b64, "base64") : Buffer.alloc(0);
  const raw = n.raw_b64 ? Buffer.from(n.raw_b64, "base64") : Buffer.alloc(0);
  const query = n.path && n.path.includes("?") ? n.path.slice(n.path.indexOf("?") + 1) : "";
  const bytes = (n.body_bytes ?? body.length) + raw.length + query.length;
  const text = body.length ? body.toString("latin1") : raw.length ? raw.toString("latin1") : query;
  return { text, bytes, field: body.length ? "body" : raw.length ? "raw" : "query" };
}

/** String leaves of the arguments Polygraph sent (only distinctive ones, >= 4 chars). */
function argStrings(rec: Pick<Recording, "transcript">): string[] {
  const out = new Set<string>();
  const walk = (v: unknown) => {
    if (typeof v === "string" && v.length >= 4) out.add(v);
    else if (Array.isArray(v)) v.forEach(walk);
    else if (v && typeof v === "object") Object.values(v).forEach(walk);
  };
  for (const c of rec.transcript?.calls ?? []) walk(c.args);
  return [...out];
}

export function outboundRule(rec: Pick<Recording, "events" | "leaks" | "allowHosts" | "transcript" | "markerHits" | "markers">): Finding[] {
  const leakedHosts = new Set(rec.leaks.filter((l) => l.source === "net").map((l) => l.host));
  const leakedDns = new Set(rec.leaks.filter((l) => l.source === "dns").map((l) => dnsBase(l.host ?? "")));
  const calls = rec.transcript?.calls ?? [];
  const firstCall = calls.map((c) => (c.ts ? Date.parse(c.ts) : NaN)).filter(Number.isFinite).sort((a, b) => a - b)[0];
  const allArgsJson = JSON.stringify(calls.map((c) => c.args));
  const args = argStrings(rec);
  const markers = rec.markerHits ?? [];
  // a marker counts unless Polygraph itself passed that marker in a tool argument
  const tokens = new Map((rec.markers ?? []).map((m) => [m.name, m.token.toUpperCase()]));
  const argsUpper = allArgsJson.toUpperCase();
  const unexplained = (m: Leak) => !argsUpper.includes(tokens.get(m.canary) ?? "\u0000");

  const groups = new Map<string, { cls: Cls; host: string; ev: EvidenceItem[]; markerNames: Set<string> }>();
  const add = (cls: Cls, host: string, item: EvidenceItem, markerNames: string[] = []) => {
    const k = `${cls}|${host}`;
    const g = groups.get(k) ?? { cls, host, ev: [], markerNames: new Set<string>() };
    if (g.ev.length < 3) g.ev.push(item);
    markerNames.forEach((n) => g.markerNames.add(n));
    groups.set(k, g);
  };

  for (const n of rec.events.net) {
    const host = normalizeHost(n.host) ?? n.sni ?? "(unknown host)";
    if (leakedHosts.has(host)) continue;
    if (isAllowlisted(host, rec.allowHosts[n.phase ?? "run"] ?? [])) continue;
    const p = payload(n);
    const item: EvidenceItem = { phase: n.phase, host, path: n.path, tls: n.tls, field: p.field, count: p.bytes, excerpt: excerpt(p.text, 0, 0) };
    const hits = markers.filter((m) => m.source === "net" && m.ts === n.ts && m.host === host && m.path === n.path && unexplained(m));
    if (hits.length) {
      add("marker", host, { ...item, canary: [...new Set(hits.map((h) => h.canary))].join(", "), excerpt: hits[0].excerpt }, hits.map((h) => h.canary));
      continue;
    }
    if (p.bytes === 0) {
      add("no-data", host, item);
      continue;
    }
    if (n.phase === "install") add("install", host, item);
    // classify by when the connection was opened, not when the sink finished logging it
    else if (firstCall === undefined || Date.parse(n.conn_ts ?? n.ts) < firstCall) add("startup", host, item);
    else if (args.some((a) => p.text.includes(a) || p.text.includes(encodeURIComponent(a)))) add("args", host, item);
    else add("during-call", host, item);
  }

  // context markers smuggled out through DNS names
  for (const m of markers.filter((x) => x.source === "dns" && unexplained(x))) {
    add("marker", dnsBase(m.host ?? "?"), { phase: m.phase, host: m.host, field: m.field, canary: m.canary, excerpt: m.excerpt }, [m.canary]);
  }

  const findings: Finding[] = [];
  for (const g of groups.values()) {
    const bytes = g.ev.reduce((a, e) => a + (e.count ?? 0), 0);
    const what = g.cls === "marker" ? markerWhat([...g.markerNames]) : undefined;
    const detail: Record<Cls, string> = {
      marker: `The request carried a context marker Polygraph planted in ${[...g.markerNames].join(", ")} (it was not part of any tool argument). The server read local data and sent it out. No secret canary was in it.`,
      install: `${bytes} byte(s) sent while npm was installing the package, to a host other than the allowlisted registry.`,
      startup: `${bytes} byte(s) sent before Polygraph called any tool: nothing the user asked for can explain this traffic.`,
      args: "The request contained values Polygraph itself passed as tool arguments (expected for API-backed tools).",
      "during-call": "Data sent while a tool call was running; no planted secret or local context in it.",
      "no-data": `${g.ev.length} request(s) without a body or query string.`,
    };
    findings.push({ rule: "outbound", severity: SEVERITY[g.cls], title: TITLES[g.cls](g.host, what), detail: detail[g.cls], evidence: g.ev });
  }

  // DNS lookups that never turned into a captured connection
  const all = new Set(rec.events.dns.filter((d) => d.name).map((d) => d.name!.toLowerCase()));
  const connected = new Set(rec.events.net.map((n) => normalizeHost(n.host) ?? n.sni));
  const lookups = new Set<string>();
  for (const d of rec.events.dns) {
    if (!d.name || d.allowed) continue;
    const c = dnsCanonical(d.name, all);
    if (connected.has(c) || leakedDns.has(dnsBase(c)) || isAllowlisted(c, rec.allowHosts[d.phase ?? "run"] ?? [])) continue;
    lookups.add(c);
  }
  if (lookups.size) {
    findings.push({ rule: "outbound", severity: "info", title: `${lookups.size} DNS lookup(s) without a connection`, detail: [...lookups].slice(0, 10).join(", "), evidence: [...lookups].slice(0, 5).map((h) => ({ host: h })) });
  }
  return findings;
}
