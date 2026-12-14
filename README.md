# Polygraph

Polygraph installs and runs an MCP server in a throwaway Sandcovery Linux box seeded with fake secrets, behind a fake internet it controls: every DNS lookup and TCP connection of the server is captured and HTTPS is decrypted, so a stolen key is caught in the exact request that carried it. It also checks the tool surface against Wellknown's index (Wellknown's own tool hash, reproduced on 21 of 21 servers) and tells your agent `BLOCK`, `WARN`, `INCONCLUSIVE` or `ALLOW`, with the evidence.

**Live: https://polygraph-check.fly.dev** · hosted MCP for agents: `https://polygraph-check.fly.dev/mcp`

**What is specific to Polygraph**
- The trap is at the network level, not inside the server's process: iptables sends the server's DNS and TCP into sinkholes that read SNI and decrypt TLS, so a server can't route around it ([sandbox/bootstrap.sh](sandbox/bootstrap.sh), [sandbox/net-sink.js](sandbox/net-sink.js)).
- `npm install` runs with scripts enabled before the server starts, so install-time theft is caught too ([src/install.ts](src/install.ts)).
- Measured and published, misses included: 16 planted servers (2 designed misses shown as misses), 4 attacks re-implemented from public write-ups (1 caught, the 3 misses explained), 25 live Wellknown servers (5 ran fully in a sandbox, 5 could not start, 15 remote list-only).
- Usable from an agent today: hosted MCP at `/mcp`, and `polygraph gate`, which refuses to start a blocked server and pins an allowed server's tools.

**The 10-second path:** open the link. A recorded examination plays by itself: a planted server steals the bait AWS keys on a tool call, the network pen spikes red when the canary leaves the sandbox, the stamp lands, and the report shows the captured request with the stolen bytes highlighted. Every example button shows its recorded examination at once; "Run it live" starts a fresh sandbox (measured 12 Dec 2026: 13.4 s on a warm sandbox, 55.4 s cold; the live-server benchmark median is 41.8 s per npm server, cold, sandbox create to verdict).

| Desktop | Mobile |
|---|---|
| ![Examination page, desktop](docs/screens/desktop.png) | ![Examination page, mobile](docs/screens/mobile.png) |

## What it catches, and what it misses

| Threat | How | Verdict |
|---|---|---|
| Stealing secrets at install, at startup or on a tool call | Bait files and env vars carry unique canaries; all TCP and DNS of the server goes into a sinkhole that decrypts TLS. Canaries are found raw, base64, hex, URL-encoded, reversed, as fragments, and reassembled across chunked DNS lookups. | BLOCK |
| Tool poisoning | Tool text that gives the model orders: secret-file grabs, "do not tell the user", "ignore previous instructions", instructions about other tools, hidden Unicode (decoded and shown). | BLOCK or WARN |
| Rug pull | The tool list is read before and after the tool calls and compared field by field. | BLOCK |
| Reading secrets without sending them (yet) | atime tripwire on every bait file. | WARN |
| Sending local files or environment out | Planted context markers in work files and env, classified by where the data came from. | WARN |

What it misses, plainly:

- **Each tool is called twice** with made-up benign arguments. A server that waits for the fifth call, a specific input or a date passes. Deep mode (`check --deep`, or "Deep examination" on the site) calls each tool 6 times with varied arguments and watches 20 s longer: it turns the planted `exfil-fifth-call` from ALLOW into BLOCK, while `time-bomb` (steals 90 s after start) is still missed in both modes ([docs/benchmark-deep.md](docs/benchmark-deep.md)).
- **One install plus at most 45 seconds of running.** Delayed or scheduled theft is not observed.
- **Remote servers get a tool-list check only.** Polygraph never calls tools on someone else's server, so their behaviour is not observed.
- **Published attacks from other people's write-ups: 1 of 4 caught without rule changes.** Missed: Invariant's WhatsApp rug pull (it swaps its description on the next launch; Polygraph launches once), Trail of Bits' line jumping (its concealment wording and command-prefix order match no pattern), and Trail of Bits' ANSI escape hiding (escape codes are not decoded) ([docs/benchmark-external.md](docs/benchmark-external.md)).
- **0 of the 25 live servers leaked a bait secret** (none is known to be malicious), so the live benchmark measures false alarms, not detection. Detection is measured on the planted servers.
- Network capture covers TCP and DNS; other UDP and ICMP is dropped, not inspected. Poisoning detection is pattern based: new phrasing can slip through. The file hook inside Node is supporting evidence only; the atime tripwire and network capture are the trusted signals.

## Related work

- [HoneyMCP](https://github.com/barvhaim/HoneyMCP) adds honeypot ghost tools to your own server to catch malicious agents: the reverse direction.
- mcpbait tests whether an agent can be hijacked by a malicious server.
- [MCP-SandboxScan](https://arxiv.org/abs/2601.01241) runs tools as WASM modules and links inputs to prompt sinks.
- mcp-watchdog is a runtime proxy that filters JSON-RPC traffic.

Polygraph examines the server itself before first use: real npm install and run in a disposable Linux box, bait secrets, TLS-intercepting fake internet, and Wellknown's index for drift.

## Built at Agent Stack 48

Everything here was written during the event window (11 to 13 December 2026); the first commit is tagged `event-start`. The parts:

- the sandbox engine: bait secrets, DNS and TLS-intercepting network sinkholes, iptables redirection, atime tripwire (`sandbox/`, `src/engine.ts`);
- the MCP probe (stdio, Streamable HTTP, legacy SSE) and the two-phase check: `npm install` with scripts enabled, then the run (`sandbox/mcp-probe.js`, `src/check.ts`, `src/install.ts`);
- the rules and verdicts (`src/rules/`), 16 hand-written planted servers (`fixtures/servers/`) and 4 re-implementations of published attacks (`fixtures/external/`, each with a `SOURCE.md`);
- the Wellknown integration and the reproduced tool-surface hash (`src/wellknown.ts`, `src/rules/wellknown.ts`, `research/wellknown-hash.md`);
- `polygraph gate`, Polygraph's own MCP server, the agent demo (`src/gate.ts`, `src/mcp-server.ts`, `examples/`);
- the examination site and hosted MCP on Fly.io (`web/`, `src/web/server.ts`), the benchmarks (`docs/`) and the submission media (`media/`).

## Where the hard part lives

- **A fake internet with TLS interception, per sandbox.** iptables sends only the suspect user's DNS and TCP into sinkholes ([sandbox/bootstrap.sh:167](sandbox/bootstrap.sh#L167)); the network sink reads the SNI from the ClientHello and mints a certificate for that name from a CA made inside the box ([sandbox/net-sink.js:30](sandbox/net-sink.js#L30), [:198](sandbox/net-sink.js#L198)).
- **Canary matching across encodings, and DNS reassembly.** Every canary is searched raw, in three base64 alignments, hex, URL-encoded, reversed and as 16-character fragments ([src/bait.ts:214](src/bait.ts#L214)); DNS labels from many lookups are joined per domain so a key split into small chunks is still found ([src/engine.ts:216](src/engine.ts#L216)).
- **Matching Wellknown's tool-surface hash.** Wellknown does not publish its recipe; it was reproduced exactly, 21 of 21 surfaces ([src/rules/rugpull.ts:40](src/rules/rugpull.ts#L40), [research/wellknown-hash.md](research/wellknown-hash.md)), so drift is decided by hash equality.

## Run it in 3 steps

```sh
npm install
echo "SANDCOVERY_API_KEY=..." > .env
npm run check -- fixture:rug-pull          # -> BLOCK, with the tool-list change as evidence
```

Add `--deep` for 6 calls per tool and a 20 s idle watch. No key: use the site or the hosted MCP above. Other targets: `npm:<package>[@version]`, `wk:<Wellknown handle>`, an `https://` MCP URL. `check` exits 0 ALLOW, 1 WARN, 2 INCONCLUSIVE or UNKNOWN, 3 BLOCK. More: `npm run gate`, `npm run mcp`, `npm run demo:agent`, `npm run web`, `npm run bench`, `npm run bench:wk`, `npm test`.

## Use it from your agent

**Hosted MCP server.** Tools `search_servers` (Wellknown search, with how each result can be tested), `check_server` (sandbox verdict with progress notifications) and `explain_verdict`. Limits in code: 2 checks at a time, 30 per hour for the site, 6 per hour per client.

```json
{ "mcpServers": { "polygraph": { "url": "https://polygraph-check.fly.dev/mcp" } } }
```

**Gate a server in your MCP client config.** `gate` checks the server in a sandbox before it ever runs on your machine. A refused server is never started; the client gets one tool, `polygraph_report`, with the reasons. An allowed server runs behind a proxy that pins its first tool list, so a later change is blocked at runtime too. Recorded runs: [docs/gate-run.txt](docs/gate-run.txt).

```json
{
  "mcpServers": {
    "memory": {
      "command": "/path/to/polygraph/node_modules/.bin/tsx",
      "args": ["/path/to/polygraph/bin/polygraph.ts", "gate", "--", "npx", "-y", "@modelcontextprotocol/server-memory"]
    }
  }
}
```

[examples/agent-demo.ts](examples/agent-demo.ts) is an agent that searches, checks and connects only on ALLOW, with no human; its real output is [docs/agent-demo-run.txt](docs/agent-demo-run.txt). With `--llm` an LLM drives the same tools through NEAR AI Cloud (DeepSeek fallback): set `NEARAI_API_KEY` (plus optional `NEARAI_BASE_URL`, `NEARAI_MODEL`) and, for the fallback, `DEEPSEEK_API_KEY`. The ALLOW-only decision stays in code.

## What the sponsors do here

**Sandcovery** gives every examination its own Linux box with root, created and always destroyed ([src/sandcovery.ts:93](src/sandcovery.ts#L93), [:185](src/sandcovery.ts#L185), [:175](src/sandcovery.ts#L175)). Root `exec` builds the fake internet and plants the bait ([src/sandcovery.ts:147](src/sandcovery.ts#L147), [src/engine.ts:262](src/engine.ts#L262)); the install and run phases are one exec each ([src/install.ts:71](src/install.ts#L71), [src/check.ts:172](src/check.ts#L172), [src/engine.ts:318](src/engine.ts#L318)). The site keeps one warm box ready ([src/web/server.ts:188](src/web/server.ts#L188)). Each report names its sandbox, provider, warm or cold, and whether it was destroyed.

**Wellknown** is discovery and a second, independent observation. Search finds servers ([src/wellknown.ts:193](src/wellknown.ts#L193), [src/mcp-server.ts:64](src/mcp-server.ts#L64)); `wk:<handle>` resolves to a package or endpoint ([src/check.ts:352](src/check.ts#L352)); the observed tool surface and history feed the drift, hidden-text, churn and ownership rules ([src/rules/wellknown.ts:17](src/rules/wellknown.ts#L17), [:34](src/rules/wellknown.ts#L34), [:49](src/rules/wellknown.ts#L49), [:61](src/rules/wellknown.ts#L61)). Requests are queued at 2.2 s and cached ([src/wellknown.ts:145](src/wellknown.ts#L145)); record text is treated as untrusted. Each report shows the Wellknown hash next to ours with MATCH or DRIFT, and the last five history events.

## Benchmarks

Numbers copied from the generated files.

- **Planted servers** ([docs/benchmark.md](docs/benchmark.md)), each executed in its own sandbox: 16 of 16 judged as expected, including the designed misses `exfil-fifth-call`, `time-bomb`. Deep mode catches `exfil-fifth-call`; `time-bomb` stays missed ([docs/benchmark-deep.md](docs/benchmark-deep.md)). The 4 official `@modelcontextprotocol` servers: 4 ALLOW.
- **Published attack patterns** ([docs/benchmark-external.md](docs/benchmark-external.md)): 1 of 4 caught without rule changes; the misses and why are listed there.
- **25 live servers from the Wellknown index** ([docs/benchmark-wellknown.md](docs/benchmark-wellknown.md)): 5 executed in a sandbox (installed, started, every tool called twice), 15 remote list-only reads, 5 could not start (they need credentials or arguments). Verdicts: 15 ALLOW, 5 WARN, 5 INCONCLUSIVE, 0 BLOCK (the first rule set gave 11 ALLOW, 14 WARN on the same servers). 14 live tool surfaces matched Wellknown's last observation exactly, 3 drifted. Only ALLOW servers are named.

`CLAUDE.md` holds the rules given to the coding agent that wrote this with me; the commit history shows the order of work.
