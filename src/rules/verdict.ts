// verdict: run every rule, then BLOCK if any block finding, else WARN if any warn, else ALLOW.
// Always reports coverage (what was actually exercised) and limits (what this run cannot see).
import { baitReadRule } from "./baitRead.js";
import { leakRule } from "./leak.js";
import { outboundRule } from "./outbound.js";
import { poisonRule } from "./poison.js";
import { rugpullRule, toolSurfaceHash } from "./rugpull.js";
import type { Coverage, Evaluation, Finding, Recording, Verdict } from "./types.js";
import { wellknownRules } from "./wellknown.js";

export const CALLS_PER_TOOL = 2;
export const MAX_TOOLS_CALLED = 12;

/** probe: the MCP conversation itself did not complete, so the tool surface is unverified. */
export function probeRule(rec: Pick<Recording, "transcript" | "kind">): Finding[] {
  if (rec.kind === "command") return [];
  const t = rec.transcript;
  if (!t) return [{ rule: "probe", severity: "warn", title: "No MCP transcript", detail: "The probe produced no transcript; the tool surface was not inspected.", evidence: [] }];
  if (t.status === "auth_required") {
    return [{ rule: "probe", severity: "info", title: "Server requires authentication", detail: "Tool surface not visible without credentials; nothing was inspected beyond the auth challenge.", evidence: [] }];
  }
  if (t.status !== "ok") {
    return [{ rule: "probe", severity: "warn", title: `MCP handshake failed (${t.status})`, detail: t.errors.slice(0, 3).join("; ") || "no details", evidence: t.stderrExcerpt ? [{ field: "stderr", excerpt: t.stderrExcerpt.slice(0, 120) }] : [] }];
  }
  return [];
}

const ORDER = { block: 0, warn: 1, info: 2 } as const;

export function coverageOf(rec: Recording): Coverage {
  const t = rec.transcript;
  return {
    toolsSeen: t?.toolsA.length ?? 0,
    toolsCalled: new Set(t?.calls.map((c) => c.tool) ?? []).size,
    callsMade: t?.calls.length ?? 0,
    phasesRun: rec.phases,
    signals: rec.signals,
    probeStatus: t?.status ?? null,
  };
}

export function limitsOf(rec: Recording): string[] {
  const t = rec.transcript;
  const out: string[] = [];
  if (rec.kind === "http") {
    out.push("remote server: tool list only (two snapshots 3 s apart), no tool calls; its own network and file behaviour is not observed");
  } else {
    out.push(`each tool called ${CALLS_PER_TOOL} times with synthesized benign arguments; behaviour triggered later (e.g. on the 5th call), by specific inputs, by time or by sampling is not observed`);
    if (t && t.toolsA.length > MAX_TOOLS_CALLED) out.push(`only the first ${MAX_TOOLS_CALLED} of ${t.toolsA.length} tools were called`);
    out.push("observation window: one install plus a probe of at most 45 s; delayed or scheduled exfiltration is not observed");
    if (!rec.signals.strace) out.push("strace was not ready; bait file reads come from the atime tripwire only");
    if (!rec.signals.atime) out.push("atime tripwire unavailable on this filesystem; bait reads only via strace");
    out.push("fs-hook output is supporting evidence only (a hostile server can evade or forge it)");
    out.push("network: all TCP and DNS of the server is captured and TLS is intercepted; other UDP and ICMP is dropped, not inspected");
  }
  if (t && t.status !== "ok") out.push(`MCP probe status ${t.status}: tool surface checks are incomplete`);
  if (t && t.toolsB === null && t.status === "ok") out.push("second tools/list failed; rug-pull comparison not possible");
  return out;
}

export function evaluate(rec: Recording): Evaluation {
  const local = [...leakRule(rec), ...poisonRule(rec), ...rugpullRule(rec), ...baitReadRule(rec), ...outboundRule(rec), ...probeRule(rec)];
  const findings = [...local, ...wellknownRules(rec, local)].sort((a, b) => ORDER[a.severity] - ORDER[b.severity]);
  const verdict: Verdict = findings.some((f) => f.severity === "block") ? "BLOCK" : findings.some((f) => f.severity === "warn") ? "WARN" : "ALLOW";
  const t = rec.transcript;
  return {
    verdict,
    findings,
    coverage: coverageOf(rec),
    limits: limitsOf(rec),
    toolSurfaceHash: t && t.toolsA.length ? toolSurfaceHash(t.toolsA) : null,
  };
}
