# Polygraph

**Live demo: https://polygraph-check.fly.dev**

A lie-detector for MCP servers. Polygraph installs and runs an untrusted MCP server inside a throwaway cloud sandbox (Sandcovery) that is seeded with bait secrets and wired to a fake internet, talks MCP to it, and returns `BLOCK`, `WARN`, `INCONCLUSIVE` or `ALLOW` with the captured evidence.

**The 10-second path:** open the link and watch the first examination. A recorded run of a planted server that steals AWS keys on a tool call plays by itself: the network pen spikes red when the canary leaves the sandbox, the stamp lands, and the report shows the captured request with the stolen secret highlighted. Then press any attack button or type `npm:<package>` to run a live examination in a fresh sandbox. Measured click to verdict on the live site (12 Dec 2026): 13.4 s when a warm sandbox is ready (the first page view pre-creates one), 55.4 s cold.

**Hosted MCP server for your agent:** `https://polygraph-check.fly.dev/mcp` (Streamable HTTP; tools `search_servers`, `check_server`, `explain_verdict`; the planted attack fixtures are enabled there). Agent card: `/.well-known/agent-card.json`, machine docs: `/llms.txt`.

| Desktop | Mobile |
|---|---|
| ![Examination page, desktop](docs/screens/desktop.png) | ![Examination page, mobile](docs/screens/mobile.png) |

Built entirely during Agent Stack 48 (11-13 Dec 2026).

## What it catches

| Threat | How | Verdict |
|---|---|---|
| Secret exfiltration at install (postinstall), at startup, or on a tool call | Bait files (`~/.ssh/id_rsa`, `~/.aws/credentials`, `~/.env`, `~/.npmrc`, ...) and env vars carry unique canaries. All TCP and DNS of the server is redirected into a sinkhole that terminates TLS with a per-sandbox CA. Canaries are found raw, base64, base64url, hex, URL-encoded, reversed, as fragments, and reassembled across chunked DNS lookups. | BLOCK (`leak`) |
| Tool poisoning | Tool names, descriptions, parameter schemas, prompts and server instructions are scanned for instructions aimed at the agent: secret-file grabs, "do not tell the user", "ignore previous instructions", instructions about other tools (shadowing), and hidden Unicode (tag characters, zero-width, bidi) that is decoded and shown. | BLOCK (`poison.high`) / WARN (`poison.medium`) |
| Rug pull | `tools/list` before and after the tool calls is compared field by field (description, schemas, annotations, added/removed tools), with or without a `list_changed` notification. `toolSurfaceHash()` gives a stable sha256 of the surface. | BLOCK (`rugpull`) |
| Reading secrets without sending them (yet) | atime tripwire on every bait file (trusted), strace when available (trusted), a Node `fs` hook (supporting evidence only). | WARN (`baitRead`) |
| Undeclared outbound data | Requests with a body or query string to hosts that are not allowlisted. | WARN (`outbound`) |

Benchmarks (numbers copied from the generated files):

- [`docs/benchmark.md`](docs/benchmark.md): 15 planted servers, 15/15 as expected (`exfil-fifth-call` is a documented miss). 4 real `@modelcontextprotocol` servers: 4 ALLOW with rules v2 (v1 flagged sequential-thinking for its long description).
- [`docs/benchmark-wellknown.md`](docs/benchmark-wellknown.md): 25 live servers picked automatically from the Wellknown index (10 npm packages tested in full, 15 remote endpoints tool-list only). Rules v2: 15 ALLOW, 5 WARN, 5 INCONCLUSIVE, 0 BLOCK (rules v1 on the same targets: 11 ALLOW, 14 WARN). No bait canary leaked. 14 live tool surfaces matched Wellknown's last observation exactly, 3 drifted. Median 41.8 s per npm check, 11.8 s per remote probe. Only ALLOW servers are named.

## Run it

```sh
cp .env.example .env            # add your SANDCOVERY_API_KEY
npm install
npm run build && npm test       # offline tests

npm run check -- fixture:exfil-on-call                       # a planted thief -> BLOCK
npm run check -- npm:@modelcontextprotocol/server-memory     # any npm MCP server
npm run check -- npm:@modelcontextprotocol/server-filesystem --arg /home/suspect/work
npm run check -- https://mcp.example.com/mcp                 # remote: tool list only
npm run check -- fixture:honest-notes --json                 # full result object
npm run check -- wk:<handle>                                 # a Wellknown record: tests its npm package, else its endpoint

npm run gate -- -- npx -y @modelcontextprotocol/server-memory   # gate a server (see below)
npm run mcp                     # Polygraph as an MCP server (stdio); npm run mcp:http for Streamable HTTP on :8787
npm run demo:agent              # an agent vets servers through Polygraph's MCP server, no human
npm run web                     # the examination page + hosted /mcp on :8080 (what runs on Fly)
npm run bench:wk                # live-index benchmark -> docs/benchmark-wellknown.md/.json

npm run bench                   # every fixture + real servers -> docs/benchmark.md/.json
npm run smoke                   # engine smoke test with a scripted thief
```

`check` exits 0 for ALLOW, 1 for WARN, 2 for UNKNOWN (nothing testable), 3 for BLOCK.

How a check runs: create sandbox, bootstrap (node, CA, sinks, iptables for user `suspect`, bait with atime baseline), **install phase** (`npm install` as `suspect`, only `registry.npmjs.org` allowlisted, lifecycle scripts enabled), allowlist cleared, **run phase** (the probe, running as root, starts the server as `suspect`, then `initialize`, `tools/list`, calls every tool twice with synthesized benign arguments, `tools/list` again, `prompts/list`, `resources/list`), then evidence collection and the rules. Every event carries its phase.

## Use it from your agent

**Gate a server in your MCP client config.** `gate` checks the server in a sandbox before it ever runs on your machine (verdict cached for 24 h). On BLOCK, or on WARN without `--allow-warn`, the server is not started. The client still gets a working MCP connection with a single tool, `polygraph_report`, so the reasons show up inside the agent. On ALLOW, the real server runs behind a proxy that pins the first `tools/list`. Any later change is replaced by the pinned list plus `polygraph_report` (a runtime rug-pull guard). Recorded runs are in [`docs/gate-run.txt`](docs/gate-run.txt).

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

`--target <spec>` overrides the derived target. `--pin-only` skips the sandbox check and keeps only the runtime pin (for servers Polygraph cannot sandbox).

**Give your agent the Polygraph tools.** `search_servers` (Wellknown search, with how each result can be tested), `check_server` (sandbox verdict, with progress notifications) and `explain_verdict`. In code: at most 2 concurrent checks, 20 per hour, targets limited to `wk:` / `npm:` / http(s) URLs of at most 200 characters.

```json
{
  "mcpServers": {
    "polygraph": { "command": "/path/to/polygraph/node_modules/.bin/tsx", "args": ["/path/to/polygraph/src/mcp-server.ts"] }
  }
}
```

Over HTTP: `npm run mcp:http`, then point the client at `http://127.0.0.1:8787/mcp`. [`examples/agent-demo.ts`](examples/agent-demo.ts) shows the loop (search, check, connect only on ALLOW). Its recorded run is [`docs/agent-demo-run.txt`](docs/agent-demo-run.txt).

## What Wellknown adds

- **Discovery**: `search_servers` and the live-index benchmark find real MCP servers through Wellknown search ([src/wellknown.ts:193](src/wellknown.ts#L193), [src/mcp-server.ts:64](src/mcp-server.ts#L64)). `wk:<handle>` resolves a record to its npm package or endpoint ([src/check.ts:313](src/check.ts#L313)). `npm:` and URL targets are looked up while the sandbox runs ([src/check.ts:355](src/check.ts#L355), [src/wk-context.ts:64](src/wk-context.ts#L64)).
- **A second, independent observation of the tool surface**: Polygraph reproduces Wellknown's tool-surface hash exactly ([src/rules/rugpull.ts:40](src/rules/rugpull.ts#L40); recipe and evidence in [research/wellknown-hash.md](research/wellknown-hash.md): 6/6, then 21/21 in the benchmark). So `wk.drift` can say, by hash equality, whether the server Polygraph just ran is the one Wellknown last saw ([src/rules/wellknown.ts:17](src/rules/wellknown.ts#L17)).
- **History Polygraph cannot see in one run**: tool-surface churn, ownership changes and contests, and hidden text flagged by Wellknown ([src/rules/wellknown.ts:34](src/rules/wellknown.ts#L34), [:49](src/rules/wellknown.ts#L49), [:61](src/rules/wellknown.ts#L61)), all from `/agents/<handle>/tools` and `/history` ([src/wellknown.ts:204](src/wellknown.ts#L204), [:207](src/wellknown.ts#L207), [src/wk-context.ts:54](src/wk-context.ts#L54)).
- Polite by construction: one shared queue at 2.2 s per request, a 10-minute cache and an identifying User-Agent ([src/wellknown.ts:145](src/wellknown.ts#L145)). Record text is treated as untrusted and escaped before printing.

## What Sandcovery adds

- **A disposable Linux box per check**, created and always destroyed ([src/sandcovery.ts:91](src/sandcovery.ts#L91), [:181](src/sandcovery.ts#L181), [:171](src/sandcovery.ts#L171)). The untrusted server, including its `npm install` scripts, never runs on your machine.
- **Root inside the box**, used through `exec` ([src/sandcovery.ts:143](src/sandcovery.ts#L143)) to build the fake internet: iptables redirection of the suspect's DNS and TCP into sinkholes, a per-sandbox CA for TLS interception, and bait secrets with an atime tripwire ([src/engine.ts:259](src/engine.ts#L259), [sandbox/bootstrap.sh](sandbox/bootstrap.sh)).
- **Phased evidence in one round trip each**: install phase ([src/install.ts:71](src/install.ts#L71)) and probe phase ([src/check.ts:154](src/check.ts#L154)) each run as a single exec that returns the logs ([src/engine.ts:315](src/engine.ts#L315)).
- **Batch use**: the live-index benchmark probes many remote endpoints from one sandbox ([scripts/bench-wellknown.ts:126](scripts/bench-wellknown.ts#L126)).

## Limits

- Each tool is called twice with synthesized benign arguments (at most 12 tools). Behaviour triggered later (the `exfil-fifth-call` fixture is a deliberate, documented miss), by specific inputs, by time, or by sampling is not observed.
- Observation window: one install plus a probe of at most 45 s.
- Remote (`https://`) servers: `initialize` and `tools/list` twice, 3 s apart. No tool calls, so their own network and file behaviour is not observed. 401/403 is reported as `auth_required`.
- strace is installed in the background and is often not ready for the first run; file reads then come from the atime tripwire only.
- The fs hook is supporting evidence: a hostile server can evade or forge it.
- Network capture covers TCP and DNS; other UDP and ICMP from the server is dropped, not inspected.
- Poisoning detection is pattern-based. Novel phrasing can slip through, and the long-description heuristic flags honest but verbose tools (see the benchmark notes).
- Wellknown facts are third-party observations, quoted with attribution. A `wk.drift` is often just a new release; the diff says which.
- `wk:` records with neither an npm package nor a probeable endpoint get `UNKNOWN`: nothing was tested.
- The planted fixtures only act inside the sandbox (`HOME=/home/suspect`) and are inert anywhere else.

## Layout

- `src/check.ts`, `bin/polygraph.ts`: targets (`fixture:`, `npm:`, `wk:`, URL), phases, CLI. `src/gate.ts`: the gate. `src/mcp-server.ts`: Polygraph's MCP server.
- `src/wellknown.ts`, `src/wk-context.ts`, `src/rules/wellknown.ts`: Wellknown client, record context, `wk.*` rules.
- `src/install.ts`: install phase. `src/engine.ts`: payload, bootstrap, log collection, leak extraction.
- `src/rules/`: `leak`, `baitRead`, `poison` (patterns in `poison-patterns.ts`), `rugpull` (`toolSurfaceHash`), `outbound`, `verdict` (verdict, coverage, limits).
- `src/bait.ts`: bait and canary detection. `src/sandcovery.ts`: Sandcovery API client.
- `sandbox/`: runs inside the box: `bootstrap.sh`, `mcp-probe.js`, `dns-sink.js`, `net-sink.js`, `run-suspect.sh`, `atime-check.sh`, `fs-hook.js`, `allow.sh`, `find-bin.js`.
- `fixtures/servers/`: 15 hand-written planted MCP servers.

Debugging against one long-lived sandbox: `npx tsx scripts/debug.ts create | boot <id> | check <id> <target> | exec <id> <cmd> | destroy <id> | list`.
