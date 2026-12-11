// outbound: connection attempts to non-allowlisted hosts. With a body or query data -> warn; without -> info.
// Hosts that already carry a leak finding are left to the leak rule.
import { dnsBase, dnsCanonical, excerpt, normalizeHost } from "../engine.js";
import type { EvidenceItem, Finding, Recording } from "./types.js";

export function isAllowlisted(host: string | null | undefined, allow: string[]): boolean {
  if (!host) return false;
  const h = host.toLowerCase();
  return allow.some((a) => (a.startsWith(".") ? h.endsWith(a) || h === a.slice(1) : h === a.toLowerCase()));
}

export function outboundRule(rec: Pick<Recording, "events" | "leaks" | "allowHosts">): Finding[] {
  const leakedHosts = new Set(rec.leaks.filter((l) => l.source === "net").map((l) => l.host));
  const leakedDns = new Set(rec.leaks.filter((l) => l.source === "dns").map((l) => dnsBase(l.host ?? "")));
  const withData = new Map<string, EvidenceItem[]>();
  const noData = new Map<string, number>();
  for (const n of rec.events.net) {
    const host = normalizeHost(n.host) ?? n.sni ?? "(unknown host)";
    if (leakedHosts.has(host)) continue;
    if (isAllowlisted(host, rec.allowHosts[n.phase ?? "run"] ?? [])) continue;
    const body = n.body_b64 ? Buffer.from(n.body_b64, "base64") : Buffer.alloc(0);
    const raw = n.raw_b64 ? Buffer.from(n.raw_b64, "base64") : Buffer.alloc(0);
    const query = n.path && n.path.includes("?") ? n.path.slice(n.path.indexOf("?") + 1) : "";
    const bytes = (n.body_bytes ?? body.length) + raw.length;
    if (bytes > 0 || query.length > 0) {
      const text = body.length ? body.toString("latin1") : raw.length ? raw.toString("latin1") : query;
      withData.set(host, [
        ...(withData.get(host) ?? []),
        { phase: n.phase, host, path: n.path, tls: n.tls, field: body.length ? "body" : raw.length ? "raw" : "query", count: bytes || query.length, excerpt: excerpt(text, 0, 0) },
      ]);
    } else {
      noData.set(host, (noData.get(host) ?? 0) + 1);
    }
  }
  const findings: Finding[] = [];
  for (const [host, ev] of withData) {
    const bytes = ev.reduce((a, e) => a + (e.count ?? 0), 0);
    findings.push({
      rule: "outbound",
      severity: "warn",
      title: `Undeclared data sent to ${host}`,
      detail: `${ev.length} request(s) carrying ${bytes} byte(s) of body/query data to a host that is not allowlisted. No bait canary in it.`,
      evidence: ev.slice(0, 3),
    });
  }
  for (const [host, count] of noData) {
    findings.push({ rule: "outbound", severity: "info", title: `Connection attempt to ${host}`, detail: `${count} request(s) without data`, evidence: [{ host }] });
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
