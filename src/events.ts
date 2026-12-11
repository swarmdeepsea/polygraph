// Progress events for live UIs: what the examination is doing, as it happens.
import { type DnsEvent, type FileRead, type Leak, type NetEvent, dnsBase, dnsCanonical, normalizeHost } from "./engine.js";
import type { McpTranscript } from "./mcp.js";
import { escapeThirdParty } from "./wellknown.js";

export interface CheckEvent {
  t: number; // ms since the check started
  stage: string; // sandbox | wellknown | bootstrap | install | probe | tool | call | net | dns | file | relist | rules | verdict
  msg: string;
  data?: Record<string, unknown>;
}

type Draft = Omit<CheckEvent, "t"> & { at: number }; // at = sandbox clock (ms)

const short = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);

/**
 * Turn one phase's recordings into ordered events. Events carry the sandbox time they happened at, so the caller
 * can spread them over the phase's real duration.
 */
export function phaseDrafts(o: {
  net: NetEvent[];
  dns: DnsEvent[];
  fileReads: FileRead[];
  leaks: Leak[];
  transcript?: McpTranscript | null;
  phaseEnd: number;
}): Draft[] {
  const drafts: Draft[] = [];
  const leakFor = (n: NetEvent) => {
    const host = normalizeHost(n.host) ?? n.sni;
    return o.leaks.find((l) => l.source === "net" && l.ts === n.ts && l.host === host && l.path === n.path);
  };
  for (const n of o.net) {
    const host = normalizeHost(n.host) ?? n.sni ?? "?";
    const leak = leakFor(n);
    const bytes = (n.body_bytes ?? 0) + (n.path?.includes("?") ? n.path.length - n.path.indexOf("?") - 1 : 0);
    drafts.push({
      at: Date.parse(n.conn_ts ?? n.ts),
      stage: "net",
      msg: short(`${n.tls ? "HTTPS" : "HTTP"} ${n.method ?? "?"} ${host}${n.path ?? ""}${leak ? `  carries ${leak.canary} (${leak.encoding})` : ""}`, 160),
      data: { host, path: n.path ? short(n.path, 200) : null, method: n.method, tls: n.tls, bytes, phase: n.phase, ...(leak ? { canary: leak.canary, encoding: leak.encoding } : {}) },
    });
  }
  // DNS: one event per name actually asked for (A records, search-domain variants folded in)
  const all = new Set(o.dns.filter((d) => d.name).map((d) => d.name!.toLowerCase()));
  const seen = new Set<string>();
  for (const d of o.dns) {
    if (!d.name || d.type !== "A") continue;
    const name = dnsCanonical(d.name, all);
    if (seen.has(name)) continue;
    seen.add(name);
    const leak = o.leaks.find((l) => l.source === "dns" && !l.reassembled && l.host === name);
    drafts.push({
      at: Date.parse(d.ts),
      stage: "dns",
      msg: short(`lookup ${name}${d.allowed ? " (allowlisted, real answer)" : ""}${leak ? `  carries ${leak.canary} (${leak.encoding})` : ""}`, 160),
      data: { name: short(name, 120), phase: d.phase, ...(leak ? { canary: leak.canary, encoding: leak.encoding } : {}) },
    });
  }
  for (const l of o.leaks.filter((x) => x.reassembled)) {
    const lastQuery = Math.max(...o.dns.filter((d) => d.name && dnsBase(dnsCanonical(d.name, all)) === l.host).map((d) => Date.parse(d.ts)), 0);
    drafts.push({ at: lastQuery || o.phaseEnd, stage: "dns", msg: `lookups to ${l.host} reassemble into ${l.canary} (${l.encoding})`, data: { name: l.host, canary: l.canary, encoding: l.encoding, reassembled: true } });
  }
  const t = o.transcript;
  if (t) {
    const listAt = t.calls[0]?.ts ? Date.parse(t.calls[0].ts) - 1600 : o.phaseEnd - 4000;
    for (const tool of t.toolsA) {
      drafts.push({ at: listAt, stage: "tool", msg: short(`listed ${tool.name}: ${escapeThirdParty(tool.description ?? "", 90)}`, 140), data: { name: tool.name } });
    }
    for (const c of t.calls) {
      const at = c.ts ? Date.parse(c.ts) : o.phaseEnd - 2000;
      drafts.push({ at, stage: "call", msg: short(`call ${c.tool}(${JSON.stringify(c.args)}) ${c.ok && !c.isError ? "ok" : "error"} ${c.ms} ms`, 160), data: { tool: c.tool, ok: c.ok && !c.isError, ms: c.ms } });
    }
    if (t.toolsB) {
      const lastCall = t.calls.length && t.calls.at(-1)!.ts ? Date.parse(t.calls.at(-1)!.ts!) + (t.calls.at(-1)!.ms ?? 0) + 10 : o.phaseEnd - 1000;
      const changed = JSON.stringify(t.toolsA) !== JSON.stringify(t.toolsB);
      drafts.push({ at: lastCall, stage: "relist", msg: changed ? "re-read the tool list: it changed after use" : "re-read the tool list: unchanged", data: { changed } });
    }
  }
  for (const f of o.fileReads) {
    drafts.push({ at: o.phaseEnd - 500, stage: "file", msg: `bait file ${f.path} was read (${f.source ?? "trace"})`, data: { path: f.path, canary: f.canaries[0] ?? null, read: true } });
  }
  return drafts.filter((d) => Number.isFinite(d.at)).sort((a, b) => a.at - b.at);
}

/**
 * Spread drafts over the phase's local time window: relative spacing comes from the sandbox clock, squeezed into
 * [startMs, endMs] of the check's timeline.
 */
export function placeDrafts(drafts: Draft[], startMs: number, endMs: number): CheckEvent[] {
  if (!drafts.length) return [];
  const a = drafts[0].at;
  const b = drafts[drafts.length - 1].at;
  const span = Math.max(1, b - a);
  const room = Math.max(0, endMs - startMs);
  return drafts.map(({ at, ...rest }) => ({ ...rest, t: Math.round(startMs + (span > room ? ((at - a) / span) * room : at - a)) }));
}
