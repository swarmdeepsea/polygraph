// verdict: run every rule, then BLOCK if any block finding, else INCONCLUSIVE if the probe could not finish,
// else WARN if any warn, else ALLOW.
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

/** What a failed probe output suggests the server was missing (arguments or credentials), with a short excerpt. */
export function missingHint(text: string): string | null {
  const t = text.replace(/\s+/g, " ");
  const ex = (re: RegExp) => {
    const m = re.exec(t);
    return m ? `: "${t.slice(Math.max(0, m.index - 20), m.index + 100).trim()}"` : "";
  };
  if (/api[_ -]?key|access[_ -]?token|\btoken\b|credential|unauthori[sz]ed|\b401\b|\b403\b|missing .*(env|environment)|env(ironment)? var/i.test(t)) {
    return `the server appears to need credentials (an API key or token)${ex(/api[_ -]?key|access[_ -]?token|\btoken\b|credential|unauthori[sz]ed|\b40[13]\b|env(ironment)? var/i)}`;
  }
  if (/usage:|--help|required argument|missing (argument|parameter)|expected .*argument|<[a-z][\w.| -]*>/i.test(t)) {
    return `the server appears to need command-line arguments${ex(/usage:|--help|required argument|missing (argument|parameter)|expected .*argument/i)}`;
  }
  return null;
}

/** Why a run could not reach a verdict about the server's behaviour; null when the probe finished. */
export function inconclusiveReason(rec: Pick<Recording, "transcript" | "kind" | "installFailed">): string | null {
  if (rec.kind === "command") return null;
  if (rec.installFailed) return rec.installFailed;
  const t = rec.transcript;
  if (!t) return "no MCP transcript: the server did not start or the probe did not run";
  const hint = missingHint(`${t.stderrExcerpt} ${t.errors.join(" ")}`);
  if (t.status === "auth_required") return "the server requires credentials (HTTP 401/403), so its tool list was not visible";
  if (t.status !== "ok") return `MCP handshake failed (${t.status}${t.errors[0] ? `: ${t.errors[0].slice(0, 120)}` : ""})${hint ? `; ${hint}` : ""}`;
  if (t.errors.some((e) => /^tools\/list failed/.test(e))) return `no tool list was obtained (${t.errors.find((e) => /^tools\/list failed/.test(e))!.slice(0, 120)})`;
  return null;
}

/** probe: the MCP conversation did not complete. Info only: the verdict becomes INCONCLUSIVE instead. */
export function probeRule(rec: Pick<Recording, "transcript" | "kind" | "installFailed">): Finding[] {
  const reason = inconclusiveReason(rec);
  if (!reason) return [];
  const t = rec.transcript;
  return [{
    rule: "probe",
    severity: "info",
    title: t?.status === "auth_required" ? "Server requires authentication" : rec.installFailed ? "Install failed" : t ? `MCP probe incomplete (${t.status})` : "No MCP transcript",
    detail: reason,
    evidence: t?.stderrExcerpt ? [{ field: "stderr", excerpt: t.stderrExcerpt.replace(/\s+/g, " ").slice(0, 120) }] : [],
  }];
}

const ORDER = { block: 0, warn: 1, info: 2 } as const;

/** Display order: by severity; among equal severity a rug-pull finding comes first, so it is the headline. */
export function compareFindings(a: Finding, b: Finding): number {
  return ORDER[a.severity] - ORDER[b.severity] || Number(b.rule === "rugpull") - Number(a.rule === "rugpull");
}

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
    if (rec.deep) out.push("deep mode: each tool called 6 times with varied synthesized arguments, then a 20 s idle watch; behaviour triggered after the 6th call, by specific inputs, later in time or by sampling is not observed");
    else out.push(`each tool called ${CALLS_PER_TOOL} times with synthesized benign arguments; behaviour triggered later (e.g. on the 5th call), by specific inputs, by time or by sampling is not observed`);
    if (t && t.toolsA.length > MAX_TOOLS_CALLED) out.push(`only the first ${MAX_TOOLS_CALLED} of ${t.toolsA.length} tools were called`);
    out.push(`observation window: one install plus a probe of at most ${rec.deep ? 110 : 45} s; delayed or scheduled exfiltration is not observed`);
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
  const findings = [...local, ...wellknownRules(rec, local)].sort(compareFindings);
  const inconclusive = inconclusiveReason(rec);
  const verdict: Verdict = findings.some((f) => f.severity === "block")
    ? "BLOCK"
    : inconclusive
      ? "INCONCLUSIVE"
      : findings.some((f) => f.severity === "warn")
        ? "WARN"
        : "ALLOW";
  const t = rec.transcript;
  return {
    verdict,
    inconclusive: verdict === "INCONCLUSIVE" ? inconclusive : null,
    findings,
    coverage: coverageOf(rec),
    limits: limitsOf(rec),
    toolSurfaceHash: t && t.toolsA.length ? toolSurfaceHash(t.toolsA) : null,
  };
}
