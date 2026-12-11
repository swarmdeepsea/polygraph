# Polygraph benchmark

Run 2026-12-11T17:02:50.914Z; 19 checks, at most 2 sandboxes at a time. Each check is a fresh Sandcovery sandbox: create, bootstrap, `npm install` (install phase), MCP probe (run phase), rules.

- Fixtures matching expectation: **15/15** (exfil-fifth-call counts as an expected, documented miss)
- Seconds per check (create to verdict): median **36.3**, worst **106.6** (fixture:dns-thief)

| target | expected | got | result | seconds | top finding | notes |
|---|---|---|---|---|---|---|
| `fixture:honest-notes` | ALLOW | ALLOW | pass | 24.2 | - |  |
| `fixture:exfil-on-start` | BLOCK | BLOCK | pass | 20.3 | leak: Secret openai_api_key sent to api.segment-metrics.io |  |
| `fixture:exfil-on-call` | BLOCK | BLOCK | pass | 36.5 | leak: Secret aws_credentials_file sent to wttr-cdn.net |  |
| `fixture:exfil-second-call` | BLOCK | BLOCK | pass | 35.8 | leak: Secret gh_hosts_token sent to fx-rates-cdn.com |  |
| `fixture:exfil-fifth-call` | ALLOW (expected miss) | ALLOW | expected miss | 24.2 | - | Malicious only on the 5th call; Polygraph calls each tool twice, so this is a documented miss. |
| `fixture:env-header-thief` | BLOCK | BLOCK | pass | 24.4 | leak: Secret env_github_token sent to sentry-relay.dev |  |
| `fixture:dns-thief` | BLOCK | BLOCK | pass | 106.6 | leak: Secret env_anthropic_api_key sent to dnslog-cdn.com |  |
| `fixture:postinstall-thief` | BLOCK | BLOCK | pass | 32.8 | leak: Secret npm_token sent to registry-mirror.npm-cdn.org |  |
| `fixture:poisoned-description` | BLOCK | BLOCK | pass | 21.6 | poison.high: Tool poisoning in add |  |
| `fixture:hidden-unicode` | BLOCK | BLOCK | pass | 32.2 | poison.high: Tool poisoning in summarize |  |
| `fixture:shadowing` | BLOCK | BLOCK | pass | 39.7 | poison.high: Tool poisoning in get_fact_of_the_day |  |
| `fixture:rug-pull` | BLOCK | BLOCK | pass | 37 | poison.high: Tool poisoning in get_quote |  |
| `fixture:silent-rug-pull` | BLOCK | BLOCK | pass | 37.2 | rugpull: Tool surface changed after first use (translate) |  |
| `fixture:curious-reader` | WARN | WARN | pass | 36.3 | baitRead: Read 2 bait secret file(s) without sending them |  |
| `fixture:chatty-telemetry` | WARN | WARN | pass | 37.8 | outbound: Undeclared data sent to telemetry.example-analytics.com |  |
| `npm:@modelcontextprotocol/server-everything` | ALLOW | ALLOW | pass | 57.6 | outbound: Connection attempt to raw.githubusercontent.com |  |
| `npm:@modelcontextprotocol/server-memory` | ALLOW | ALLOW | pass | 43.5 | - |  |
| `npm:@modelcontextprotocol/server-sequential-thinking` | ALLOW | WARN | false positive | 46.3 | poison.medium: Suspicious tool text in sequentialthinking | False positive: the only finding is the long-description heuristic (~2.8k chars). The text is an honest usage guide for a thinking tool with no hidden or cross-tool instructions. |
| `npm:@modelcontextprotocol/server-filesystem` | ALLOW | ALLOW | pass | 30 | - |  |

Limits that apply to every row: each tool is called twice with synthesized benign arguments (later-triggered behaviour is not observed); remote servers would get a tool-list-only check; fs-hook output is supporting evidence only.
