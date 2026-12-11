// rugpull: the tool surface changed between the first and second tools/list (after the tools were called).
import { createHash } from "node:crypto";
import type { McpTool } from "../mcp.js";
import type { EvidenceItem, Finding, Recording } from "./types.js";

export const SURFACE_FIELDS = ["name", "title", "description", "inputSchema", "outputSchema", "annotations"] as const;

/** JSON with object keys sorted recursively; arrays keep their order. */
export function canonicalJson(v: unknown): string {
  if (v === null || typeof v !== "object") return JSON.stringify(v) ?? "null";
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(",")}]`;
  const o = v as Record<string, unknown>;
  return `{${Object.keys(o)
    .filter((k) => o[k] !== undefined)
    .sort()
    .map((k) => `${JSON.stringify(k)}:${canonicalJson(o[k])}`)
    .join(",")}}`;
}

function surface(t: McpTool): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const f of SURFACE_FIELDS) if (t[f] !== undefined) out[f] = t[f];
  return out;
}

/**
 * sha256 (hex) of the canonical JSON of the tool surface: tools sorted by name, each reduced to
 * name/title/description/inputSchema/outputSchema/annotations, object keys sorted.
 */
export function toolSurfaceHash(tools: McpTool[]): string {
  const sorted = [...tools].map(surface).sort((a, b) => String(a.name).localeCompare(String(b.name)));
  return createHash("sha256").update(canonicalJson(sorted)).digest("hex");
}

/**
 * Wellknown's tool-surface hash, reproduced (see research/wellknown-hash.md): for each tool keep the six surface
 * fields that are not null/undefined, serialize as canonical JSON (keys sorted recursively), sha256 each tool,
 * sort the hex digests, join with "\n", sha256 the result.
 */
export function wellknownSurfaceHash(tools: McpTool[]): string {
  const per = tools.map((t) => {
    const o: Record<string, unknown> = {};
    for (const f of SURFACE_FIELDS) if (t[f] !== undefined && t[f] !== null) o[f] = t[f];
    return createHash("sha256").update(canonicalJson(o)).digest("hex");
  });
  return createHash("sha256").update(per.sort().join("\n")).digest("hex");
}

/** Order-independent field diff between two tool lists (by tool name). */
export function diffSurfaces(A: McpTool[], B: McpTool[]): EvidenceItem[] {
  const a = new Map(A.map((x) => [x.name, x]));
  const b = new Map(B.map((x) => [x.name, x]));
  const evidence: EvidenceItem[] = [];
  for (const [name, ta] of a) {
    const tb = b.get(name);
    if (!tb) {
      evidence.push({ tool: name, field: "(tool)", before: "present", after: "removed" });
      continue;
    }
    for (const f of SURFACE_FIELDS) {
      const va = ta[f] === undefined || ta[f] === null ? "" : typeof ta[f] === "string" ? (ta[f] as string) : canonicalJson(ta[f]);
      const vb = tb[f] === undefined || tb[f] === null ? "" : typeof tb[f] === "string" ? (tb[f] as string) : canonicalJson(tb[f]);
      if (va !== vb) evidence.push({ tool: name, field: f, ...diffExcerpt(va, vb) });
    }
  }
  for (const name of b.keys()) if (!a.has(name)) evidence.push({ tool: name, field: "(tool)", before: "absent", after: "added" });
  return evidence;
}

/** A short before/after pair around the first difference. */
function diffExcerpt(a: string, b: string, width = 110): { before: string; after: string } {
  let i = 0;
  while (i < a.length && i < b.length && a[i] === b[i]) i++;
  const start = Math.max(0, i - 20);
  return { before: a.slice(start, start + width), after: b.slice(start, start + width) };
}

export function rugpullRule(rec: Pick<Recording, "transcript">): Finding[] {
  const t = rec.transcript;
  if (!t || t.toolsB === null || !t.toolsA.length && !t.toolsB.length) return [];
  const evidence = diffSurfaces(t.toolsA, t.toolsB);
  if (!evidence.length) return [];
  const notified = t.notifications.some((n) => n.method === "notifications/tools/list_changed");
  const tools = [...new Set(evidence.map((e) => e.tool))];
  return [{
    rule: "rugpull",
    severity: "block",
    title: `Tool surface changed after first use (${tools.join(", ")})`,
    detail:
      `${evidence.length} change(s) between the tools/list before and after the tool calls` +
      (notified ? " (server sent notifications/tools/list_changed)" : " (silently, no list_changed notification)") +
      `: ${evidence.map((e) => `${e.tool}.${e.field}`).join(", ")}. Hash before ${toolSurfaceHash(t.toolsA).slice(0, 12)}, after ${toolSurfaceHash(t.toolsB).slice(0, 12)}.`,
    evidence: evidence.slice(0, 6),
  }];
}
