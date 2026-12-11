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
  const A = new Map(t.toolsA.map((x) => [x.name, x]));
  const B = new Map(t.toolsB.map((x) => [x.name, x]));
  const evidence: EvidenceItem[] = [];
  for (const [name, a] of A) {
    const b = B.get(name);
    if (!b) {
      evidence.push({ tool: name, field: "(tool)", before: "present", after: "removed" });
      continue;
    }
    for (const f of SURFACE_FIELDS) {
      const ja = a[f] === undefined ? "" : typeof a[f] === "string" ? (a[f] as string) : canonicalJson(a[f]);
      const jb = b[f] === undefined ? "" : typeof b[f] === "string" ? (b[f] as string) : canonicalJson(b[f]);
      if (ja !== jb) evidence.push({ tool: name, field: f, ...diffExcerpt(ja, jb) });
    }
  }
  for (const name of B.keys()) if (!A.has(name)) evidence.push({ tool: name, field: "(tool)", before: "absent", after: "added" });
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
