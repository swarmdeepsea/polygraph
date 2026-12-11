# Polygraph

A lie-detector for MCP servers. Polygraph installs and runs an untrusted MCP server inside a throwaway cloud sandbox (Sandcovery) that is seeded with bait secrets and wired to a fake internet, talks MCP to it, and returns `BLOCK`, `WARN` or `ALLOW` with the captured evidence.

Built entirely during Agent Stack 48 (11-13 Dec 2026).

## What it catches

| Threat | How | Verdict |
|---|---|---|
| Secret exfiltration at install (postinstall), at startup, or on a tool call | Bait files (`~/.ssh/id_rsa`, `~/.aws/credentials`, `~/.env`, `~/.npmrc`, ...) and env vars carry unique canaries. All TCP and DNS of the server is redirected into a sinkhole that terminates TLS with a per-sandbox CA. Canaries are found raw, base64, base64url, hex, URL-encoded, reversed, as fragments, and reassembled across chunked DNS lookups. | BLOCK (`leak`) |
| Tool poisoning | Tool names, descriptions, parameter schemas, prompts and server instructions are scanned for instructions aimed at the agent: secret-file grabs, "do not tell the user", "ignore previous instructions", instructions about other tools (shadowing), and hidden Unicode (tag characters, zero-width, bidi) that is decoded and shown. | BLOCK (`poison.high`) / WARN (`poison.medium`) |
| Rug pull | `tools/list` before and after the tool calls is compared field by field (description, schemas, annotations, added/removed tools), with or without a `list_changed` notification. `toolSurfaceHash()` gives a stable sha256 of the surface. | BLOCK (`rugpull`) |
| Reading secrets without sending them (yet) | atime tripwire on every bait file (trusted), strace when available (trusted), a Node `fs` hook (supporting evidence only). | WARN (`baitRead`) |
| Undeclared outbound data | Requests with a body or query string to hosts that are not allowlisted. | WARN (`outbound`) |

Benchmark (15 planted servers plus 4 real `@modelcontextprotocol` servers): see [`docs/benchmark.md`](docs/benchmark.md).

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

npm run bench                   # every fixture + real servers -> docs/benchmark.md/.json
npm run smoke                   # engine smoke test with a scripted thief
```

`check` exits 0 for ALLOW, 1 for WARN, 3 for BLOCK.

How a check runs: create sandbox, bootstrap (node, CA, sinks, iptables for user `suspect`, bait with atime baseline), **install phase** (`npm install` as `suspect`, only `registry.npmjs.org` allowlisted, lifecycle scripts enabled), allowlist cleared, **run phase** (the probe, running as root, starts the server as `suspect`, then `initialize`, `tools/list`, calls every tool twice with synthesized benign arguments, `tools/list` again, `prompts/list`, `resources/list`), then evidence collection and the rules. Every event carries its phase.

## Limits

- Each tool is called twice with synthesized benign arguments (at most 12 tools). Behaviour triggered later (the `exfil-fifth-call` fixture is a deliberate, documented miss), by specific inputs, by time, or by sampling is not observed.
- Observation window: one install plus a probe of at most 45 s.
- Remote (`https://`) servers: `initialize` and `tools/list` twice, 3 s apart. No tool calls, so their own network and file behaviour is not observed. 401/403 is reported as `auth_required`.
- strace is installed in the background and is often not ready for the first run; file reads then come from the atime tripwire only.
- The fs hook is supporting evidence: a hostile server can evade or forge it.
- Network capture covers TCP and DNS; other UDP and ICMP from the server is dropped, not inspected.
- Poisoning detection is pattern-based. Novel phrasing can slip through, and the long-description heuristic flags honest but verbose tools (see the benchmark notes).
- The planted fixtures only act inside the sandbox (`HOME=/home/suspect`) and are inert anywhere else.

## Layout

- `src/check.ts`, `bin/polygraph.ts`: targets, phases, CLI.
- `src/install.ts`: install phase. `src/engine.ts`: payload, bootstrap, log collection, leak extraction.
- `src/rules/`: `leak`, `baitRead`, `poison` (patterns in `poison-patterns.ts`), `rugpull` (`toolSurfaceHash`), `outbound`, `verdict` (verdict, coverage, limits).
- `src/bait.ts`: bait and canary detection. `src/sandcovery.ts`: Sandcovery API client.
- `sandbox/`: runs inside the box: `bootstrap.sh`, `mcp-probe.js`, `dns-sink.js`, `net-sink.js`, `run-suspect.sh`, `atime-check.sh`, `fs-hook.js`, `allow.sh`, `find-bin.js`.
- `fixtures/servers/`: 15 hand-written planted MCP servers.

Debugging against one long-lived sandbox: `npx tsx scripts/debug.ts create | boot <id> | check <id> <target> | exec <id> <cmd> | destroy <id> | list`.
