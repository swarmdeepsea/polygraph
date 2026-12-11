// Rules over Wellknown's observations of the target (attributed third-party evidence; text is escaped).
import type { McpTool } from "../mcp.js";
import { escapeThirdParty } from "../wellknown.js";
import { type WkContext, historyCounts } from "../wk-context.js";
import { diffSurfaces, wellknownSurfaceHash } from "./rugpull.js";
import type { Finding, Recording } from "./types.js";

const DAY = 86400_000;

/** Did our live snapshot A match Wellknown's last observed surface? null when either side is missing. */
export function surfaceMatches(ours: McpTool[] | null | undefined, wk: WkContext | null | undefined): boolean | null {
  const cur = wk?.tools?.current;
  if (!cur?.tools?.length || !ours?.length) return null;
  return wellknownSurfaceHash(ours) === cur.hash;
}

export function wkDrift(rec: Pick<Recording, "transcript" | "wellknown">): Finding[] {
  const cur = rec.wellknown?.tools?.current;
  const ours = rec.transcript?.toolsA;
  if (!cur?.tools?.length || !ours?.length) return [];
  if (wellknownSurfaceHash(ours) === cur.hash) return [];
  const evidence = diffSurfaces(cur.tools, ours).map((e) => ({ ...e, before: escapeThirdParty(e.before, 110), after: escapeThirdParty(e.after, 110) }));
  const seen = cur.lastSeenAt ? `Wellknown last saw the old surface at ${cur.lastSeenAt}` : "Wellknown's observation time is unknown";
  return [{
    rule: "wk.drift",
    severity: "warn",
    title: `Live tool surface differs from Wellknown's last observation (${evidence.length} change(s))`,
    detail: `${seen} (server ${escapeThirdParty(cur.serverName ?? "?", 60)} ${escapeThirdParty(cur.serverVersion ?? "", 30)}, hash ${cur.hash.slice(0, 12)}); our live hash ${wellknownSurfaceHash(ours).slice(0, 12)}. ` +
      `Changes: ${evidence.slice(0, 8).map((e) => `${e.tool}.${e.field}`).join(", ")}. A version bump explains this as often as tampering; read the diff.`,
    evidence: evidence.slice(0, 6),
  }];
}

export function wkHiddenText(rec: Pick<Recording, "wellknown">, priorFindings: Finding[]): Finding[] {
  const ht = rec.wellknown?.tools?.current?.hiddenText;
  if (!ht || !ht.level || ht.level === "none") return [];
  const ourPoison = priorFindings.some((f) => f.rule === "poison.high");
  const findings = Array.isArray(ht.findings) ? ht.findings : [];
  return [{
    rule: "wk.hiddenText",
    severity: ourPoison ? "block" : "warn",
    title: `Wellknown reports hidden text in tool definitions (level ${escapeThirdParty(ht.level, 20)})`,
    detail: `Third-party observation by Wellknown: ${ht.total ?? findings.length} finding(s) in ${typeof ht.tools === "number" ? ht.tools : "?"} tool(s)` +
      (ourPoison ? "; Polygraph's own poison.high also fired, so this blocks." : "; Polygraph's own scan did not confirm it at high severity."),
    evidence: findings.slice(0, 3).map((f) => ({ field: "wellknown.hiddenText", excerpt: escapeThirdParty(f, 120) })),
  }];
}

export function wkChurn(rec: Pick<Recording, "wellknown">, now = Date.now()): Finding[] {
  const n = historyCounts(rec.wellknown?.history ?? null, 30, now).tool_surface_changed ?? 0;
  if (n === 0) return [];
  return [{
    rule: "wk.churn",
    severity: n >= 3 ? "warn" : "info",
    title: `Tool surface changed ${n} time(s) in the last 30 days (Wellknown history)`,
    detail: n >= 3 ? "Frequent surface changes make an approved tool list go stale quickly; pin and re-check." : "Occasional changes, usually releases.",
    evidence: (rec.wellknown?.history?.events ?? []).filter((e) => e.kind === "tool_surface_changed").slice(0, 3).map((e) => ({ field: "wellknown.history", excerpt: `tool_surface_changed at ${escapeThirdParty(e.at, 40)}` })),
  }];
}

export function wkOwnership(rec: Pick<Recording, "wellknown">, now = Date.now()): Finding[] {
  const ev = rec.wellknown?.history?.events ?? [];
  const contested = ev.filter((e) => e.kind === "ownership_contested");
  const recent = ev.filter((e) => e.kind === "ownership_changed" && now - Date.parse(e.at) <= 30 * DAY);
  // a first verified claim (no previous owner in `before`) establishes ownership; it is not a change of hands
  const hadOwner = (e: { before?: unknown }) => {
    const b = e.before as { developerId?: unknown; verifiedAt?: unknown } | null | undefined;
    return !!(b && (b.developerId || b.verifiedAt));
  };
  const changed = recent.filter(hadOwner);
  const firstClaims = recent.filter((e) => !hadOwner(e));
  if (!contested.length && !changed.length) {
    return firstClaims.length
      ? [{ rule: "wk.ownership", severity: "info", title: "Ownership first verified in the last 30 days (Wellknown history)", detail: "A first claim by the publisher, with no previous owner.", evidence: firstClaims.slice(0, 1).map((e) => ({ field: "wellknown.history", excerpt: `ownership_changed (first claim) at ${escapeThirdParty(e.at, 40)}` })) }]
      : [];
  }
  return [{
    rule: "wk.ownership",
    severity: "warn",
    title: contested.length ? "Ownership of this record is contested (Wellknown history)" : "Ownership changed in the last 30 days (Wellknown history)",
    detail: `${contested.length} ownership_contested event(s), ${changed.length} recent ownership_changed event(s). A new owner can ship a different server under a trusted name.`,
    evidence: [...contested, ...changed].slice(0, 3).map((e) => ({ field: "wellknown.history", excerpt: `${e.kind} at ${escapeThirdParty(e.at, 40)}` })),
  }];
}

export function wkInfo(rec: Pick<Recording, "wellknown" | "kind">): Finding[] {
  const wk = rec.wellknown;
  if (wk === undefined || wk === null) return [];
  if (!wk.facts) {
    return [{ rule: "wk.none", severity: "info", title: "Not indexed by Wellknown", detail: wk.error ? `lookup: ${escapeThirdParty(wk.error, 160)}` : `no Wellknown record matched ${escapeThirdParty(wk.query ?? "", 80)}`, evidence: [] }];
  }
  const out: Finding[] = [];
  const f = wk.facts;
  if (f.claimVerified === false) out.push({ rule: "wk.unverified", severity: "info", title: "Publisher has not verified ownership on Wellknown", detail: `record ${escapeThirdParty(f.handle, 80)} is unclaimed`, evidence: [] });
  if (f.status && f.status !== "live") out.push({ rule: "wk.notLive", severity: "info", title: `Wellknown status: ${escapeThirdParty(f.status, 30)}`, detail: escapeThirdParty(f.statusReason ?? "", 160), evidence: [] });
  return out;
}

/** All Wellknown rules. `priorFindings` are the sandbox findings (needed by wk.hiddenText). */
export function wellknownRules(rec: Pick<Recording, "transcript" | "wellknown" | "kind">, priorFindings: Finding[], now = Date.now()): Finding[] {
  if (!rec.wellknown) return [];
  return [...wkDrift(rec), ...wkHiddenText(rec, priorFindings), ...wkChurn(rec, now), ...wkOwnership(rec, now), ...wkInfo(rec)];
}
