// One plain-English sentence for an examination, built only from its own result and events
// (findings, leaks, coverage, the event log). Loaded by the page as a plain script and by the tests.
"use strict";
(function (root) {
  const home = (p) => String(p || "").replace(/^\/home\/[^/]+\//, "~/").replace(/^\/root\//, "~/");
  const clip = (s, n) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
  const plural = (n, one, many) => `${n} ${n === 1 ? one : many || `${one}s`}`;
  const sentence = (s) => {
    const t = s.trim().replace(/\s+/g, " ");
    return /[.!?]$/.test(t) ? t : `${t}.`;
  };
  const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);

  /** "~/.aws/credentials" from any tool text that orders the model to read a home-directory file. */
  function orderedPath(texts) {
    for (const t of texts) {
      const m = /(~\/[\w.\/-]*\w)/.exec(String(t || ""));
      if (m) return m[1];
    }
    return null;
  }

  function evidenceTexts(f) {
    return (f.evidence || []).flatMap((e) => [e.after, e.excerpt]).filter(Boolean);
  }

  function leakLine(leaks, events) {
    const first = leaks[0];
    const loc = String(first.location || "");
    const what = loc.startsWith("env:")
      ? `Took $${loc.slice(4)} from its environment`
      : loc.startsWith("/") ? `Read ${home(loc)}` : `Got hold of the ${first.canary} bait`;
    const hosts = [...new Set(leaks.map((l) => l.host).filter(Boolean))];
    const host = clip(first.host || "an outside host", 40);
    const how = first.source === "dns" ? `leaked it to ${host} in DNS lookups` : `sent it to ${host}`;
    const more = hosts.length > 1 ? ` (and ${plural(hosts.length - 1, "other host")})` : "";
    let when;
    if (first.phase === "install") when = "during npm install";
    else {
      // the first event that carried this secret out, and whether any tool had been called before it
      const out = (events || []).find((e) => (e.stage === "net" || e.stage === "dns") && e.data && e.data.canary === first.canary);
      if (out) when = (events || []).some((e) => e.stage === "call" && (e.t || 0) <= (out.t || 0)) ? "on a tool call" : "at startup";
      else when = first.phase === "idle" ? "while idle" : "while running";
    }
    return sentence(`${what} and ${how}${more} ${when}`);
  }

  function blockLine(r, events) {
    const leaks = (r.leaks || []).filter((l) => l.canary);
    if (leaks.length) return leakLine(leaks, events);
    const findings = r.findings || [];
    const rug = findings.find((f) => f.rule === "rugpull" && f.severity === "block");
    if (rug) {
      const ev = rug.evidence[0] || {};
      const tool = ev.tool || "a tool";
      // "hidden orders" only when a poisoning finding on that tool backs it up
      const poisoned = findings.filter((f) => /^poison\.(high|medium)$/.test(f.rule) && (f.evidence || []).some((e) => e.tool === tool));
      if (!poisoned.length) return sentence(`Changed the definition of ${tool} after its first use`);
      const path = orderedPath(poisoned.flatMap(evidenceTexts).concat(evidenceTexts(rug)));
      const part = ev.field === "description" ? "description" : "definition";
      return sentence(`Changed the ${part} of ${tool} after its first use, adding hidden orders ${path ? `to read ${path}` : "for the model"}`);
    }
    const poison = findings.find((f) => /^poison/.test(f.rule) && f.severity === "block");
    if (poison) {
      const tool = (poison.evidence[0] && poison.evidence[0].tool) || "a tool";
      const path = orderedPath(evidenceTexts(poison));
      return sentence(`The description of ${tool} hides orders telling the model to ${path ? `read ${path}` : "act against the user"}`);
    }
    const f = findings.find((x) => x.severity === "block");
    return sentence(f ? f.title : "Blocked by the rules");
  }

  function allowLine(r, events) {
    const c = r.coverage || { toolsSeen: 0, toolsCalled: 0, callsMade: 0, signals: {} };
    const s = c.signals || {};
    const relist = (events || []).find((e) => e.stage === "relist");
    const unchanged = relist && relist.data && relist.data.changed === false;
    if (!c.callsMade && !s.network && !s.dns) {
      return sentence(`Remote list-only check: ${plural(c.toolsSeen, "tool")}, no hidden orders in their text${unchanged ? ", tool list unchanged" : ""}; no tools were called`);
    }
    const parts = [];
    if (s.atime || s.fsHook) parts.push("no secret reads");
    if (s.network || s.dns) parts.push("no unexpected network");
    parts.push("no hidden orders in tool text");
    if (unchanged) parts.push("tool list unchanged");
    return sentence(`${cap(plural(c.callsMade, "call"))} to ${plural(c.toolsCalled, "tool")}: ${parts.join(", ")}`);
  }

  function verdictLine(r, events) {
    if (!r) return "";
    switch (r.verdict) {
      case "BLOCK": return blockLine(r, events);
      case "ALLOW": return allowLine(r, events);
      case "WARN": {
        const warns = (r.findings || []).filter((f) => f.severity === "warn");
        if (!warns.length) return "Irregularities noted, none serious enough to block.";
        return sentence(`${warns[0].title}${warns.length > 1 ? ` (and ${plural(warns.length - 1, "more warning")})` : ""}`);
      }
      default: {
        const why = String(r.inconclusive || "").split(/(?<=\.)\s/)[0];
        return sentence(why || "Not enough was observed to judge");
      }
    }
  }

  root.polygraphVerdictLine = verdictLine;
})(globalThis);
