// Slides: 8 slides, 16:9, HTML in the site's look printed to PDF with Playwright.
// Every number is read from docs/benchmark.json and docs/benchmark-wellknown*.json; the demo table is the real
// stdout of `npm run demo:agent` saved in media/assets/.
// Usage: tsx media/slides.ts -> media/pages/slides.html and media/out/polygraph-slides.pdf
import { readFileSync, statSync, writeFileSync } from "node:fs";
import { chromium } from "playwright";
import { readNumbers, serveRoot } from "./lib/serve.js";

const n = readNumbers();
const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const demo = readFileSync("media/assets/demo-agent-stdout.txt", "utf8").trim();
const URL_LIVE = "polygraph-check.fly.dev";

// planted servers: expected vs got, by expected verdict
const byExpected: Record<string, { n: number; ok: number }> = {};
for (const r of n.fixtureRows) {
  const exp = r.expected.startsWith("ALLOW (expected miss)") ? "MISS" : r.expected;
  const e = (byExpected[exp] ??= { n: 0, ok: 0 });
  e.n++;
  if (r.status === "pass" || r.status === "expected miss") e.ok++;
}
const verdicts = ["ALLOW", "WARN", "INCONCLUSIVE", "BLOCK"];
const v = (o: Record<string, number>, k: string) => o[k] ?? 0;
const real = n.realRows.map((r) => `${r.target.replace("npm:@modelcontextprotocol/", "")} ${r.got}`).join(", ");

const slide = (i: number, body: string, cls = "") => `<section class="slide ${cls}"><div class="paper"></div><div class="frame"><header><span class="mark">POLYGRAPH</span><span class="num">${i} / 8</span></header>${body}</div></section>`;

const slides: string[] = [];

// 1. title
slides.push(slide(1, `
  <div class="center">
    <h1 class="wordmark">POLYGRAPH</h1>
    <p class="lead">A lie detector for MCP servers. It runs a server in a throwaway sandbox with bait secrets and a fake internet, then tells an agent whether the server lied.</p>
    <p class="url">${URL_LIVE}</p>
    <p class="small">Agent Stack 48, 11 to 13 December 2026 · github.com/swarmdeepsea/polygraph</p>
  </div>
  <svg class="trace" width="1680" height="120" viewBox="0 0 1680 120" aria-hidden="true"><polyline id="tr" fill="none" stroke="#1F3FA6" stroke-width="3"/><polyline id="sp" fill="none" stroke="#C8281E" stroke-width="5" stroke-linejoin="round"/></svg>
`, "title"));

// 2. problem
slides.push(slide(2, `
  <h2>Agents trust whatever an MCP server says</h2>
  <div class="quotes">
    <figure><blockquote>“MCP tool poisoning can enable arbitrary code execution via unsigned tool definitions”</blockquote><figcaption>Issue title, microsoft/autogen #7427</figcaption></figure>
    <figure><blockquote>“We mostly just trust whatever a MCP server advertises”</blockquote><figcaption>r/mcp, June 2026</figcaption></figure>
  </div>
  <ul class="plain big">
    <li>A tool description is text the model obeys. A server can hide orders in it.</li>
    <li>A server can change its tool list after you approved it.</li>
    <li>A server runs on your machine with your files and your network.</li>
  </ul>
`));

// 3. what it does
const steps = [
  ["1", "Discover", "Wellknown", "Search the index. Get each server's observed tool surface and its history."],
  ["2", "Run", "Sandcovery", "A throwaway sandbox. Bait secrets with unique canaries. A fake internet that captures all TCP and DNS."],
  ["3", "Watch", "network · DNS · files · tool list", "A canary leaving in any encoding is proof. The tool list is read twice, after the calls."],
  ["4", "Verdict", "BLOCK · WARN · INCONCLUSIVE · ALLOW", "Back to the agent over MCP, with the captured request as evidence."],
];
slides.push(slide(3, `
  <h2>What Polygraph does</h2>
  <div class="steps">${steps.map(([k, t, who, d], i) => `<div class="step"><span class="k">${k}</span><h3>${t}</h3><p class="who">${esc(who)}</p><p>${esc(d)}</p></div>${i < 3 ? '<span class="arrow">→</span>' : ""}`).join("")}</div>
  <p class="lead2">Blocked servers never start on the user's machine. The server is judged by what it does, not by what it says.</p>
`));

// 4. real BLOCK report
slides.push(slide(4, `
  <h2>A real BLOCK report</h2>
  <div class="shot"><img src="/media/assets/report-block.png" alt="Report for fixture exfil-on-call"></div>
  <p class="small">Planted server exfil-on-call, recorded from the live site on 11 December 2026. It sent the bait AWS credentials, base64 encoded, in a URL. The matching bytes are underlined in red.</p>
`));

// 5. results
const fixtureRowsHtml = ["BLOCK", "WARN", "ALLOW", "MISS"].filter((k) => byExpected[k]).map((k) => `<tr><td>${k === "MISS" ? "designed miss" : k}</td><td>${byExpected[k].ok} of ${byExpected[k].n}</td></tr>`).join("");
slides.push(slide(5, `
  <h2>Results</h2>
  <div class="cols3">
    <div class="panel"><span class="big">${n.fixtureOk}/${n.fixtureTotal}</span><p>planted servers judged as expected.</p><table>${fixtureRowsHtml}</table><p class="small">Designed misses, listed not hidden: ${n.fixtureMisses.map(esc).join(", ")}. Deep mode: ${n.deep.map((d) => `${esc(d.target.replace("fixture:", ""))} ${d.default?.verdict ?? "?"} to ${d.deep.verdict}`).join("; ")}.</p></div>
    <div class="panel"><span class="big">${n.tested}</span><p>live servers from the Wellknown index (${n.testedNpm} npm, ${n.testedRemote} remote).</p>
      <table><tr><th></th><th>rules v1</th><th>rules v2</th></tr>${verdicts.map((k) => `<tr><td>${k}</td><td>${v(n.v1, k)}</td><td>${v(n.v2, k)}</td></tr>`).join("")}</table>
      <p class="small">v2 adds INCONCLUSIVE and judges outbound data by where it came from. No bait canary left any of these servers.</p></div>
    <div class="panel"><span class="big">${n.hashOk}/${n.hashTotal}</span><p>Wellknown tool-surface hashes reproduced exactly.</p>
      <p>${n.matched} live surfaces matched Wellknown's last observation. ${n.drifted} drifted.</p>
      <p class="small">Real servers on the fixture benchmark: ${esc(real)}.</p></div>
  </div>
  ${n.external ? `<p class="ext"><strong>${n.external.caught} of ${n.external.total}</strong> attacks published by others (Invariant Labs, Trail of Bits), re-implemented and run once without rule changes. Missed: ${n.external.rows.filter((r) => !r.caught).map((r) => esc(r.name)).join(", ")}.</p>` : ""}
`));

// 6. for agents
slides.push(slide(6, `
  <h2>For agents</h2>
  <div class="cols2">
    <div>
      <h3>Hosted MCP server</h3>
      <pre class="code">https://${URL_LIVE}/mcp</pre>
      <p>Tools: <code>search_servers</code>, <code>check_server</code>, <code>explain_verdict</code>.</p>
      <h3>Gate a server in your config</h3>
      <pre class="code">{ "command": ".../node_modules/.bin/tsx",
  "args": [".../bin/polygraph.ts", "gate", "--",
           "npx", "-y", "&lt;server package&gt;"] }</pre>
      <p>A refused server never starts. Your agent sees one tool, <code>polygraph_report</code>, with the reasons.</p>
    </div>
    <div>
      <h3>An agent deciding, no human (real output)</h3>
      <pre class="term">${esc(demo)}</pre>
    </div>
  </div>
`));

// 7. sponsors
slides.push(slide(7, `
  <h2>How the sponsors are used</h2>
  <div class="cols2">
    <div class="panel"><h3>Sandcovery</h3>
      <p>Every check is a fresh sandbox: create, run as root, always destroy.</p>
      <ul class="plain"><li>Root exec builds the fake internet: iptables redirection, a TLS-intercepting sinkhole with a per-sandbox CA, bait with an atime tripwire.</li><li>The untrusted server and its install scripts never touch the user's machine.</li><li>A warm sandbox, created when the page opens, skips create and bootstrap so a live check starts working at once.</li></ul>
      <p class="paths">src/sandcovery.ts · sandbox/bootstrap.sh · src/install.ts · src/web/server.ts</p></div>
    <div class="panel"><h3>Wellknown</h3>
      <p>Discovery and a second, independent observation of every server.</p>
      <ul class="plain"><li>Search finds servers and says how each can be tested.</li><li>Observed tool surface and event history feed the drift, churn, ownership and hidden-text rules.</li><li>The tool-surface hash recipe is reproduced exactly (${n.hashOk}/${n.hashTotal}), so drift is decided by hash equality.</li></ul>
      <p class="paths">src/wellknown.ts · src/wk-context.ts · src/rules/wellknown.ts · src/rules/rugpull.ts · research/wellknown-hash.md</p></div>
  </div>
`));

// 8. limits and next
slides.push(slide(8, `
  <h2>Limits and what is next</h2>
  <div class="cols2">
    <div><h3>What it cannot see</h3>
      <ul class="plain limits"><li>Each tool is called twice with made-up benign arguments. Behaviour that waits for the fifth call, a specific input or a date passes.</li><li>One install plus at most 45 seconds of running.</li><li>Remote servers get a tool-list check only. No tool calls on someone else's server.</li><li>Network capture covers TCP and DNS. Other UDP and ICMP is dropped, not inspected.</li><li>Poisoning detection is pattern based. New phrasing can slip through.</li><li>The file hook inside Node is supporting evidence only. The atime tripwire and network capture are the trusted signals.</li></ul></div>
    <div><h3>Next</h3>
      <ol class="plain limits"><li>More calls per tool, with arguments derived from each schema, to reach later-triggered behaviour.</li><li>File tracing that works for any runtime, not only Node.</li><li>Re-check a server automatically when Wellknown reports that its tool surface changed.</li></ol>
      <p class="url small-url">${URL_LIVE}</p></div>
  </div>
`));

const css = `
@page { size: 1920px 1080px; margin: 0; }
html, body { width: 1920px; margin: 0; }
.slide { position: relative; width: 1920px; height: 1080px; overflow: hidden; page-break-after: always; break-after: page; }
.slide:last-child { page-break-after: auto; break-after: auto; }
.paper { position: absolute; inset: 0; }
.frame { position: absolute; inset: 56px; border: 3px solid var(--ink); background: rgba(244,239,228,0.9); padding: 0 90px; display: flex; flex-direction: column; }
header { display: flex; justify-content: space-between; align-items: baseline; padding: 20px 0 14px; border-bottom: 3px double var(--ink); margin-bottom: 36px; }
.mark { font: 700 30px/1 var(--narrow); letter-spacing: 0.18em; } .num { font: 400 24px/1 var(--mono); color: var(--ink-soft); }
h2 { font: 700 76px/1.05 var(--narrow); margin: 0 0 30px; letter-spacing: 0.005em; }
h3 { font: 700 38px/1.1 var(--narrow); margin: 0 0 12px; }
p, li { font: 400 30px/1.45 var(--mono); margin: 0 0 14px; }
.small { font-size: 24px; color: var(--ink-soft); } .lead2 { font-size: 32px; } .big { font: 700 110px/1 var(--narrow); display: block; margin-bottom: 8px; }
code { font: 400 0.92em var(--mono); background: rgba(27,27,31,0.07); padding: 0 6px; }
ul.plain, ol.plain { margin: 0; padding-left: 1.2em; } ul.plain li, ol.plain li { margin-bottom: 14px; } ul.big li { font-size: 40px; margin-bottom: 24px; } ul.big { margin-top: 18px; }
.center { margin-top: 10px; }
.wordmark { font: 700 210px/1 var(--narrow); letter-spacing: 0.18em; margin: 0 0 22px; }
.lead { font-size: 40px; max-width: 1450px; } .url { font: 700 56px/1.1 var(--mono); margin: 30px 0 10px; } .trace { position: absolute; left: 90px; bottom: 56px; }
.quotes { display: grid; grid-template-columns: 1fr 1fr; gap: 40px; margin-bottom: 36px; }
figure { margin: 0; border-left: 8px solid var(--red); padding: 6px 0 6px 28px; }
blockquote { margin: 0 0 12px; font: 400 40px/1.35 var(--mono); } figcaption { font: 400 26px/1.3 var(--mono); color: var(--ink-soft); }
.steps { display: grid; grid-template-columns: 1fr 50px 1fr 50px 1fr 50px 1fr; align-items: stretch; gap: 0; margin: 20px 0 34px; }
.step { border: 3px solid var(--ink); padding: 26px 24px 8px; background: #FBF8F1; min-height: 560px; } .step p { font-size: 28px; line-height: 1.4; } .step .who { color: var(--blue); font-weight: 700; font-size: 25px; }
.k { font: 700 28px/1 var(--narrow); color: var(--red); } .arrow { align-self: center; text-align: center; font: 700 46px/1 var(--mono); }
.shot { width: 1620px; height: 520px; overflow: hidden; border: 2px solid var(--ink); margin: 0 0 22px; background: #F4EFE4; } .shot img { width: 1620px; display: block; }
.cols3 { display: grid; grid-template-columns: repeat(3, 1fr); gap: 28px; } .cols2 { display: grid; grid-template-columns: 1fr 1fr; gap: 56px; }
.panel { border: 3px solid var(--ink); padding: 22px 26px 10px; background: #FBF8F1; } .panel p { font-size: 26px; }
table { border-collapse: collapse; margin: 6px 0 14px; width: 100%; } td, th { font: 400 25px/1.4 var(--mono); text-align: left; padding: 4px 14px 4px 0; border-bottom: 1px dotted var(--ink-soft); } th { color: var(--ink-soft); }
.code { background: var(--ink); color: var(--paper); font: 400 25px/1.45 var(--mono); padding: 16px 20px; margin: 0 0 18px; white-space: pre-wrap; overflow-wrap: anywhere; }
.term { background: #FBF8F1; border: 3px solid var(--ink); font: 400 19px/1.5 var(--mono); padding: 18px 20px; margin: 0; white-space: pre-wrap; overflow-wrap: anywhere; }
.limits li { font-size: 26px; line-height: 1.38; margin-bottom: 9px; } .ext { font-size: 26px; margin-top: 24px; border-top: 2px dashed var(--ink-soft); padding-top: 16px; } .paths { font-size: 21px; color: var(--ink-soft); overflow-wrap: anywhere; } .small-url { font: 700 40px/1.1 var(--mono); margin-top: 30px; }
`;

const html = `<!doctype html><meta charset="utf-8"><title>Polygraph slides</title><link rel="stylesheet" href="/media/lib/brand.css"><style>${css}</style>
<body>${slides.join("\n")}
<script>
  let s = 11; const rnd = () => (s = (s * 16807) % 2147483647) / 2147483647; const pts = [], red = [];
  for (let x = 0; x <= 1680; x += 6) { let y = 66 + (rnd() - 0.5) * 7 + Math.sin(x / 70) * 3; pts.push(x + "," + y.toFixed(1)); }
  document.getElementById("tr").setAttribute("points", pts.join(" "));
  document.getElementById("sp").setAttribute("points", "1300,66 1312,66 1316,10 1336,10 1342,56 1362,70 1384,66");
</script>`;
writeFileSync("media/pages/slides.html", html);

const srv = await serveRoot();
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1920, height: 1080 } });
await page.goto(`${srv.url}/media/pages/slides.html`);
await page.evaluate(() => document.fonts.ready);
await page.waitForTimeout(400);
await page.pdf({ path: "media/out/polygraph-slides.pdf", width: "1920px", height: "1080px", printBackground: true, preferCSSPageSize: true });
// PNG previews of each slide for checking (not committed)
const count = await page.locator("section.slide").count();
for (let i = 0; i < count; i++) await page.locator("section.slide").nth(i).screenshot({ path: `media/work/slide-${i + 1}.png` });
await browser.close();
srv.close();
console.log(`${count} slides, PDF ${(statSync("media/out/polygraph-slides.pdf").size / 1e6).toFixed(2)} MB`);
