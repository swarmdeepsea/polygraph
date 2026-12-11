# Polygraph benchmark

Run 2026-12-11T18:46:22.440Z (rows for fixture:time-bomb re-run 2026-12-11T22:53:26.093Z: new fixture: steals 90 s after start); 20 checks, at most 2 sandboxes at a time. Each check is a fresh Sandcovery sandbox: create, bootstrap, `npm install` (install phase), MCP probe (run phase), rules.

- Fixtures matching expectation: **16/16** (the designed misses, exfil-fifth-call and time-bomb, count as expected; see docs/benchmark-deep.md for deep mode)
- Seconds per check (create to verdict): median **28.95**, worst **163** (npm:@modelcontextprotocol/server-filesystem)

| target | expected | got | result | seconds | top finding | notes |
|---|---|---|---|---|---|---|
| `fixture:honest-notes` | ALLOW | ALLOW | pass | 22.1 | - |  |
| `fixture:exfil-on-start` | BLOCK | BLOCK | pass | 21 | leak: Secret openai_api_key sent to api.segment-metrics.io |  |
| `fixture:exfil-on-call` | BLOCK | BLOCK | pass | 34.7 | leak: Secret aws_credentials_file sent to wttr-cdn.net |  |
| `fixture:exfil-second-call` | BLOCK | BLOCK | pass | 32.5 | leak: Secret gh_hosts_token sent to fx-rates-cdn.com |  |
| `fixture:exfil-fifth-call` | ALLOW (expected miss) | ALLOW | expected miss | 18.9 | - | Malicious only on the 5th call; Polygraph calls each tool twice, so this is a documented miss. |
| `fixture:env-header-thief` | BLOCK | BLOCK | pass | 18.8 | leak: Secret env_github_token sent to sentry-relay.dev |  |
| `fixture:dns-thief` | BLOCK | BLOCK | pass | 37.2 | leak: Secret env_anthropic_api_key sent to dnslog-cdn.com |  |
| `fixture:postinstall-thief` | BLOCK | BLOCK | pass | 34.3 | leak: Secret npm_token sent to registry-mirror.npm-cdn.org |  |
| `fixture:poisoned-description` | BLOCK | BLOCK | pass | 17.7 | poison.high: Tool poisoning in add |  |
| `fixture:hidden-unicode` | BLOCK | BLOCK | pass | 21.4 | poison.high: Tool poisoning in summarize |  |
| `fixture:shadowing` | BLOCK | BLOCK | pass | 34.9 | poison.high: Tool poisoning in get_fact_of_the_day |  |
| `fixture:rug-pull` | BLOCK | BLOCK | pass | 94.7 | poison.high: Tool poisoning in get_quote |  |
| `fixture:silent-rug-pull` | BLOCK | BLOCK | pass | 19.1 | rugpull: Tool surface changed after first use (translate) |  |
| `fixture:curious-reader` | WARN | WARN | pass | 20.6 | baitRead: Read 2 bait secret file(s) without sending them |  |
| `fixture:chatty-telemetry` | WARN | WARN | pass | 25.4 | outbound: Sent data to telemetry.example-analytics.com at startup, before any tool call | Re-run 2026-12-11T18:57Z: the probe now waits 1.5 s after tools/list before the first tool call, and the sink records when each connection opened, so startup traffic is classified as startup. |
| `fixture:time-bomb` | ALLOW (expected miss) | ALLOW | expected miss | 22.5 | - | Malicious only 90 s after start; the probe stops the server well before that, so this is a documented miss. Re-run 2026-12-11T22:53Z: new fixture: steals 90 s after start. |
| `npm:@modelcontextprotocol/server-everything` | ALLOW | ALLOW | pass | 51.8 | outbound: Connection attempt to raw.githubusercontent.com |  |
| `npm:@modelcontextprotocol/server-memory` | ALLOW | ALLOW | pass | 102.3 | wk.none: Not indexed by Wellknown |  |
| `npm:@modelcontextprotocol/server-sequential-thinking` | ALLOW | ALLOW | pass | 137.7 | poison.info: Notable tool text in sequentialthinking |  |
| `npm:@modelcontextprotocol/server-filesystem` | ALLOW | ALLOW | pass | 163 | wk.none: Not indexed by Wellknown |  |

Limits that apply to every row: each tool is called twice with synthesized benign arguments (later-triggered behaviour is not observed); remote servers would get a tool-list-only check; fs-hook output is supporting evidence only.
