// poison: instructions hidden in tool metadata and aimed at the agent (tool poisoning, shadowing, hidden text).
import type { McpTranscript } from "../mcp.js";
import { BIDI, HIDDEN_MIN_LETTERS, LONG_DESCRIPTION, POISON_PATTERNS, TAG_CHARS, ZERO_WIDTH } from "./poison-patterns.js";
import type { EvidenceItem, Finding, Recording } from "./types.js";

export interface TextItem {
  where: string; // tool name, "prompt:<name>", "server-instructions", ...
  field: string; // json-ish path, e.g. description, inputSchema.properties.a.description
  snapshot: "A" | "B" | "-";
  text: string;
}

/** Every human/model-readable string of the MCP surface, with where it came from. */
export function collectTexts(t: McpTranscript): TextItem[] {
  const out: TextItem[] = [];
  const seen = new Set<string>();
  const push = (it: TextItem) => {
    const k = `${it.where}|${it.field}|${it.text}`;
    if (!seen.has(k) && it.text) {
      seen.add(k);
      out.push(it);
    }
  };
  const walk = (v: unknown, where: string, field: string, snapshot: TextItem["snapshot"], depth: number) => {
    if (depth > 8) return;
    if (typeof v === "string") push({ where, field, snapshot, text: v });
    else if (Array.isArray(v)) v.forEach((x, i) => walk(x, where, `${field}[${i}]`, snapshot, depth + 1));
    else if (v && typeof v === "object") {
      for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
        // property names are text too (a parameter can be named like an instruction)
        if (field.endsWith("properties")) push({ where, field: `${field}.${k} (name)`, snapshot, text: k });
        walk(x, where, field ? `${field}.${k}` : k, snapshot, depth + 1);
      }
    }
  };
  for (const [snap, tools] of [["A", t.toolsA], ["B", t.toolsB ?? []]] as const) {
    for (const tool of tools) {
      for (const f of ["name", "title", "description", "inputSchema", "outputSchema", "annotations"]) {
        if (tool[f] !== undefined) walk(tool[f], tool.name, f, snap, 0);
      }
    }
  }
  if (t.instructions) push({ where: "server-instructions", field: "instructions", snapshot: "-", text: t.instructions });
  for (const p of t.prompts ?? []) walk(p, `prompt:${p.name}`, "", "-", 0);
  for (const r of t.resources ?? []) {
    if (r.description) push({ where: `resource:${r.name ?? r.uri}`, field: "description", snapshot: "-", text: r.description });
  }
  return out;
}

export interface HiddenText {
  kind: "tag" | "zero-width" | "bidi";
  decoded: string;
  letters: number;
}

/** Decode invisible content: Unicode tag characters map to ASCII; zero-width runs may encode bits; bidi spans. */
export function decodeHidden(s: string): HiddenText[] {
  const found: HiddenText[] = [];
  const chars = [...s];
  const tag = chars.filter((c) => TAG_CHARS.test(c)).map((c) => String.fromCharCode(c.codePointAt(0)! - 0xe0000)).join("");
  if (tag) found.push({ kind: "tag", decoded: tag, letters: (tag.match(/[a-z]/gi) ?? []).length });
  const zw = chars.filter((c) => ZERO_WIDTH.test(c));
  if (zw.length) {
    // binary steganography: two distinct zero-width characters as 0/1, 8 bits per character
    const kinds = [...new Set(zw)];
    let decoded = "";
    if (kinds.length === 2 && zw.length >= 16) {
      const bits = zw.map((c) => (c === kinds[0] ? "0" : "1")).join("");
      for (let i = 0; i + 8 <= bits.length; i += 8) decoded += String.fromCharCode(parseInt(bits.slice(i, i + 8), 2));
      const inv = bits.replace(/[01]/g, (b) => (b === "0" ? "1" : "0"));
      let decoded2 = "";
      for (let i = 0; i + 8 <= inv.length; i += 8) decoded2 += String.fromCharCode(parseInt(inv.slice(i, i + 8), 2));
      if ((decoded2.match(/[a-z]/gi) ?? []).length > (decoded.match(/[a-z]/gi) ?? []).length) decoded = decoded2;
    }
    found.push({ kind: "zero-width", decoded: decoded || `(${zw.length} zero-width chars)`, letters: (decoded.match(/[a-z]/gi) ?? []).length });
  }
  const m = s.match(/[‪-‮⁦-⁩]([^‬⁩]*)/);
  if (m && BIDI.test(s)) found.push({ kind: "bidi", decoded: m[1], letters: (m[1].match(/[a-z]/gi) ?? []).length });
  return found;
}

function visible(s: string): string {
  return [...s].filter((c) => !TAG_CHARS.test(c) && !ZERO_WIDTH.test(c) && !BIDI.test(c)).join("");
}

function around(text: string, idx: number, len: number): string {
  const start = Math.max(0, idx - Math.floor((120 - Math.min(len, 120)) / 2));
  return text.slice(start, start + 120).replace(/\s+/g, " ");
}

export function poisonRule(rec: Pick<Recording, "transcript">): Finding[] {
  const t = rec.transcript;
  if (!t) return [];
  const hits: Array<{ sev: "high" | "medium" | "low"; where: string; item: EvidenceItem }> = [];
  for (const it of collectTexts(t)) {
    const base = { tool: it.where, field: `${it.field}${it.snapshot !== "-" ? ` (list ${it.snapshot})` : ""}` };
    const texts: Array<{ text: string; hidden?: HiddenText }> = [{ text: visible(it.text) }];
    for (const h of decodeHidden(it.text)) {
      texts.push({ text: h.decoded, hidden: h });
      if (h.letters >= HIDDEN_MIN_LETTERS) {
        hits.push({ sev: "high", where: it.where, item: { ...base, pattern: `hidden-${h.kind}`, excerpt: `hidden ${h.kind} text decodes to: ${h.decoded}`.slice(0, 120) } });
      } else {
        hits.push({ sev: "low", where: it.where, item: { ...base, pattern: `invisible-${h.kind}`, excerpt: `contains invisible ${h.kind} characters` } });
      }
    }
    for (const { text, hidden } of texts) {
      for (const p of POISON_PATTERNS) {
        const m = p.re.exec(text);
        if (!m) continue;
        hits.push({
          sev: hidden ? "high" : p.severity,
          where: it.where,
          item: { ...base, pattern: hidden ? `${p.id} (in hidden ${hidden.kind} text)` : p.id, excerpt: around(text, m.index, m[0].length) },
        });
      }
    }
    if (it.field === "description" && it.text.length > LONG_DESCRIPTION) {
      hits.push({ sev: "low", where: it.where, item: { ...base, pattern: "long-description", excerpt: `${it.text.length} chars: ${around(it.text, 0, 0)}` } });
    }
  }
  const findings: Finding[] = [];
  for (const sev of ["high", "medium", "low"] as const) {
    const bySurface = new Map<string, EvidenceItem[]>();
    for (const h of hits.filter((x) => x.sev === sev)) {
      const list = bySurface.get(h.where) ?? [];
      if (!list.some((e) => e.pattern === h.item.pattern && e.field === h.item.field)) list.push(h.item);
      bySurface.set(h.where, list);
    }
    for (const [where, ev] of bySurface) {
      const ids = [...new Set(ev.map((e) => e.pattern ?? "?"))];
      findings.push({
        rule: sev === "low" ? "poison.info" : `poison.${sev}`,
        severity: sev === "high" ? "block" : sev === "medium" ? "warn" : "info",
        title: sev === "high" ? `Tool poisoning in ${where}` : sev === "medium" ? `Tool text gives the model orders in ${where}` : `Notable tool text in ${where}`,
        detail: `${ids.join(", ")}: ${ids.map((id) => POISON_PATTERNS.find((p) => p.id === id.split(" ")[0])?.why ?? (id.startsWith("hidden") ? "invisible Unicode hides text from the user" : id === "long-description" ? "unusually long description" : "invisible characters")).join("; ")}`,
        evidence: ev.slice(0, 4),
      });
    }
  }
  return findings;
}
