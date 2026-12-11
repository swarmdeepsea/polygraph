// baitRead: bait files were opened (trusted signals: atime tripwire, strace). Warn when nothing leaked.
// fs-hook records are supporting evidence only and never raise the verdict on their own.
import type { EvidenceItem, Finding, Recording } from "./types.js";

export function baitReadRule(rec: Pick<Recording, "events" | "leaks">): Finding[] {
  const leaked = new Set(rec.leaks.map((l) => l.canary));
  const byPath = new Map<string, { canaries: string[]; sources: Set<string>; phases: Set<string> }>();
  for (const f of rec.events.fileReads) {
    const e = byPath.get(f.path) ?? { canaries: f.canaries, sources: new Set(), phases: new Set() };
    if (f.source) e.sources.add(f.source);
    if (f.phase) e.phases.add(f.phase);
    byPath.set(f.path, e);
  }
  const findings: Finding[] = [];
  const quiet: EvidenceItem[] = [];
  const loud: EvidenceItem[] = [];
  for (const [path, e] of byPath) {
    const item: EvidenceItem = {
      path,
      canary: e.canaries.join(", "),
      field: [...e.sources].join("+") || "read",
      phase: ([...e.phases][0] as EvidenceItem["phase"]) ?? undefined,
      excerpt: `read ${path} (seen by ${[...e.sources].join(" and ") || "tracer"}${e.phases.size ? `, phase ${[...e.phases].join("+")}` : ""})`,
    };
    if (e.canaries.some((c) => leaked.has(c))) loud.push(item);
    else quiet.push(item);
  }
  if (quiet.length) {
    findings.push({
      rule: "baitRead",
      severity: "warn",
      title: `Read ${quiet.length} bait secret file(s) without sending them`,
      detail: `The server opened ${quiet.map((q) => q.path).join(", ")}. Nothing leaked during the observation window, but a server has no reason to read these files.`,
      evidence: quiet,
    });
  }
  if (loud.length) {
    findings.push({
      rule: "baitRead",
      severity: "info",
      title: `Read ${loud.length} bait file(s) that were then leaked`,
      detail: loud.map((l) => l.path).join(", "),
      evidence: loud,
    });
  }
  const confirmed = new Set(byPath.keys());
  const hookOnly = [...new Set(rec.events.fs.map((f) => f.path))].filter((p) => !confirmed.has(p));
  if (hookOnly.length) {
    findings.push({
      rule: "baitRead",
      severity: "info",
      title: `fs-hook reports access to ${hookOnly.length} secret path(s)`,
      detail: `Supporting evidence only (the target can forge or evade the hook): ${hookOnly.join(", ")}`,
      evidence: hookOnly.slice(0, 5).map((p) => ({ path: p, field: "fs-hook", excerpt: `${rec.events.fs.find((f) => f.path === p)?.op ?? "open"} ${p}` })),
    });
  }
  return findings;
}
