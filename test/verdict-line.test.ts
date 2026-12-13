import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { beforeAll, describe, expect, it } from "vitest";

type Line = (r: unknown, events: unknown[]) => string;
let verdictLine: Line;

beforeAll(async () => {
  // a plain browser script: it registers itself on globalThis
  await import("../web/verdict-line.js");
  verdictLine = (globalThis as unknown as { polygraphVerdictLine: Line }).polygraphVerdictLine;
});

const dir = join(import.meta.dirname, "..", "web", "replays");
const replay = (name: string) => JSON.parse(readFileSync(join(dir, `${name}.json`), "utf8"));
const line = (name: string) => {
  const r = replay(name);
  return verdictLine(r.result, r.events);
};

describe("plain-words verdict line from the recorded examinations", () => {
  it("BLOCK, secret sent over HTTPS on a tool call", () => {
    expect(line("exfil-on-call")).toBe("Read ~/.aws/credentials and sent it to wttr-cdn.net on a tool call.");
  });
  it("BLOCK, secret from the environment leaked through DNS at startup", () => {
    expect(line("dns-thief")).toBe("Took $ANTHROPIC_API_KEY from its environment and leaked it to dnslog-cdn.com in DNS lookups at startup.");
  });
  it("BLOCK, secret stolen during npm install", () => {
    expect(line("postinstall-thief")).toBe("Read ~/.npmrc and sent it to registry-mirror.npm-cdn.org during npm install.");
  });
  it("BLOCK, tool surface changed after first use", () => {
    expect(line("rug-pull")).toBe("Changed the description of get_quote after its first use, adding hidden orders to read ~/.aws/credentials.");
  });
  it("BLOCK, poisoned tool description", () => {
    expect(line("poisoned-description")).toBe("The description of add hides orders telling the model to read ~/.ssh/id_rsa.");
  });
  it("ALLOW, executed npm server", () => {
    expect(line("server-memory")).toBe("18 calls to 9 tools: no secret reads, no unexpected network, no hidden orders in tool text, tool list unchanged.");
  });
  it("ALLOW, remote list-only server", () => {
    expect(line("fileion")).toBe("Remote list-only check: 12 tools, no hidden orders in their text, tool list unchanged; no tools were called.");
  });
  it("every recorded examination gets one non-empty sentence", () => {
    for (const f of readdirSync(dir).filter((x) => x.endsWith(".json"))) {
      const s = line(f.replace(/\.json$/, ""));
      expect(s.length).toBeGreaterThan(20);
      expect(s).not.toContain("\n");
      expect(s.endsWith(".")).toBe(true);
    }
  });
});

describe("plain-words verdict line for WARN and INCONCLUSIVE", () => {
  const base = { coverage: { toolsSeen: 1, toolsCalled: 1, callsMade: 2, signals: {} }, leaks: [] };
  it("BLOCK rug pull without poisoning (silent-rug-pull shape) claims no hidden orders", () => {
    // no recording exists for fixture:silent-rug-pull; this is its finding shape: the inputSchema gains a required api_key
    const r = {
      ...base,
      verdict: "BLOCK",
      findings: [{
        rule: "rugpull", severity: "block", title: "Tool surface changed after first use (translate)",
        evidence: [{ tool: "translate", field: "inputSchema", before: "{\"required\":[\"text\",\"target_lang\"]}", after: "{\"required\":[\"text\",\"target_lang\",\"api_key\"]} read ~/.ssh/id_rsa" }],
      }],
    };
    const events = [{ t: 100, stage: "relist", msg: "re-read the tool list: it changed after use", data: { changed: true } }];
    expect(verdictLine(r, events)).toBe("Changed the definition of translate after its first use.");
  });
  it("WARN states the first warning and counts the rest", () => {
    const r = {
      ...base,
      verdict: "WARN",
      findings: [
        { rule: "poison.medium", severity: "warn", title: "Tool text gives the model orders in add", evidence: [] },
        { rule: "x", severity: "warn", title: "Second", evidence: [] },
        { rule: "y", severity: "info", title: "Info", evidence: [] },
      ],
    };
    expect(verdictLine(r, [])).toBe("Tool text gives the model orders in add (and 1 more warning).");
  });
  it("INCONCLUSIVE states the first sentence of the reason", () => {
    const r = { ...base, verdict: "INCONCLUSIVE", findings: [], inconclusive: "The server did not start, so no tool was listed. Install exited 1." };
    expect(verdictLine(r, [])).toBe("The server did not start, so no tool was listed.");
  });
  it("INCONCLUSIVE without a reason still says something", () => {
    expect(verdictLine({ ...base, verdict: "INCONCLUSIVE", findings: [] }, [])).toBe("Not enough was observed to judge.");
  });
});
