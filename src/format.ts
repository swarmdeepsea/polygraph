// Human-readable rendering of a check result (CLI, explain_verdict).
import type { CheckResult } from "./check.js";
import type { Finding } from "./rules/index.js";

export function formatResult(r: CheckResult): string {
  const out: string[] = [];
  const sec = (ms: number) => (ms / 1000).toFixed(1) + "s";
  out.push(`${r.verdict}  ${r.target}${r.testedAs ? `  (tested as ${r.testedAs})` : ""}`);
  if (r.inconclusive) out.push(`  not enough to judge: ${r.inconclusive}`);
  const sev = (f: Finding) => (f.severity === "block" ? "BLOCK" : f.severity === "warn" ? "WARN " : "info ");
  for (const f of r.findings) {
    out.push(`  [${sev(f)}] ${f.rule}: ${f.title}`);
    out.push(`          ${f.detail.slice(0, 300)}`);
    for (const e of f.evidence.slice(0, 3)) {
      const where = [e.phase, e.tool && `tool ${e.tool}`, e.field, e.host && `${e.host}${e.path ?? ""}`].filter(Boolean).join(" | ");
      if (e.before !== undefined) out.push(`          - ${where}: "${e.before}" -> "${e.after}"`);
      else out.push(`          - ${where}${e.excerpt ? `: ${e.excerpt}` : ""}`);
    }
  }
  if (!r.findings.length) out.push("  no findings");
  const c = r.coverage;
  const sig = Object.entries(c.signals).map(([k, v]) => `${k}${v ? "" : "(off)"}`).join(" ");
  out.push(`  coverage: ${c.toolsSeen} tools seen, ${c.toolsCalled} called, ${c.callsMade} calls; phases ${c.phasesRun.join("+") || "-"}; probe ${c.probeStatus ?? "-"}; signals ${sig}`);
  if (r.toolSurfaceHash) out.push(`  tool surface hash: ${r.toolSurfaceHash}`);
  const w = r.wellknown;
  if (w) {
    if (!w.handle) out.push(`  wellknown: not indexed${w.error ? ` (${w.error})` : ""}`);
    else {
      const hist = Object.entries(w.historyCounts30d).map(([k, v]) => `${k} ${v}`).join(", ") || "none";
      out.push(`  wellknown (${w.lookup}): ${w.handle} | status ${w.status}${w.statusReason ? ` (${w.statusReason})` : ""} | last ok ${w.lastObservedOkAt ?? "-"} | claim verified ${w.claimVerified} | publisher ${w.publisherName ?? "-"}`);
      out.push(`             observed tools ${w.observedToolCount ?? "-"} hash ${w.observedToolHash?.slice(0, 16) ?? "-"} last seen ${w.observedLastSeenAt ?? "-"} | live matches observed: ${w.liveMatchesObserved ?? "n/a"} | hidden text ${w.hiddenTextLevel ?? "-"} | 30-day history: ${hist}`);
    }
  }
  const t = r.timings;
  out.push(`  timings: create ${sec(t.create)}, bootstrap ${sec(t.bootstrap)}, install ${sec(t.install)}, run ${sec(t.run)}, total ${sec(t.total)} (sandbox ${r.sandboxId} on ${r.provider})`);
  out.push("  limits:");
  for (const l of r.limits) out.push(`   - ${l}`);
  return out.join("\n");
}
