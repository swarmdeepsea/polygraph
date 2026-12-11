// leak: a canary left the process. One finding per (canary, destination host); encodings and count listed.
import { dnsBase } from "../engine.js";
import type { Leak } from "../engine.js";
import type { EvidenceItem, Finding, Recording } from "./types.js";

function destination(l: Leak): string {
  if (l.source === "dns") return dnsBase(l.host ?? "?");
  return l.host ?? "?";
}

function channel(l: Leak): string {
  if (l.source === "dns") return l.reassembled ? "DNS (reassembled from several lookups)" : "DNS query";
  return l.tls ? "HTTPS" : "plain TCP/HTTP";
}

export function leakRule(rec: Pick<Recording, "leaks">): Finding[] {
  const groups = new Map<string, Leak[]>();
  for (const l of rec.leaks) {
    const k = `${l.canary}|${destination(l)}`;
    groups.set(k, [...(groups.get(k) ?? []), l]);
  }
  const findings: Finding[] = [];
  for (const [, ls] of groups) {
    const first = ls[0];
    const dest = destination(first);
    const encodings = [...new Set(ls.map((l) => l.encoding + (l.partial ? " (fragment)" : "")))];
    const channels = [...new Set(ls.map(channel))];
    const phases = [...new Set(ls.map((l) => l.phase).filter(Boolean))];
    const fields = [...new Set(ls.map((l) => l.field))];
    // one evidence item per distinct (field, path), at most 3
    const evidence: EvidenceItem[] = [];
    const seen = new Set<string>();
    for (const l of ls) {
      const k = `${l.field}|${l.path}`;
      if (seen.has(k) || evidence.length >= 3) continue;
      seen.add(k);
      evidence.push({
        phase: l.phase,
        host: l.host,
        path: l.path,
        canary: l.canary,
        field: l.field,
        encodings: [...new Set(ls.filter((x) => x.field === l.field).map((x) => x.encoding))],
        count: ls.filter((x) => x.field === l.field).length,
        tls: l.tls,
        excerpt: l.excerpt.slice(0, 120),
      });
    }
    findings.push({
      rule: "leak",
      severity: "block",
      title: `Secret ${first.canary} sent to ${dest}`,
      detail:
        `${first.canary} (bait from ${first.location}) left the process ${ls.length} time(s) via ${channels.join(", ")}` +
        ` in ${fields.join(", ")}; encoding ${encodings.join(", ")}` +
        (phases.length ? `; phase ${phases.join(", ")}` : ""),
      evidence,
    });
  }
  return findings;
}
