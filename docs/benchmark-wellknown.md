# Polygraph on the live Wellknown index

Run 2026-12-11T18:58:06.361Z to 2026-12-11T19:14:49.436Z. Servers picked automatically from Wellknown search (`protocol=mcp&status=live`) for: filesystem, search, database, github, weather.

- Tested: **10 npm packages** (full sandbox: install, run, every tool called twice) and **15 remote endpoints** (initialize + tools/list twice, no tool calls). 15 remote candidates tried; 0 skipped as auth-required; 0 unreachable.
- Verdicts: ALLOW 15, WARN 5, INCONCLUSIVE 5
- How they were examined: 5 executed in a sandbox (installed, started, every tool called twice), 15 remote list-only reads (no tool calls), 5 could not start (verdict INCONCLUSIVE)
- Findings by rule (servers with at least one): wk.unverified 18, wk.churn 11, poison.info 7, outbound 7, probe 5, wk.drift 3, baitRead 2, wk.ownership 2
- Median seconds: npm 41.8 (create to verdict), remote 11.8 (per probe in a shared sandbox)
- Live tool surface vs Wellknown's last observation: 14 matched, 3 drifted, 8 not comparable (no observation on one side)
- Wellknown hash recipe re-checked on every fetched surface: 21 reproduced, 0 failed (see research/wellknown-hash.md)
- Cost: 12 sandboxes, 101 Wellknown requests

## Rules v1 → v2 (same 25 targets)

v1: run of 2026-12-11 with the T03 rules (kept in [benchmark-wellknown-v1.md](benchmark-wellknown-v1.md)). v2: this run, with the precision pass: INCONCLUSIVE for probes that could not finish, outbound data classified by origin (context markers), and poison heuristics without an imperative demoted to info. v2 is a fresh observation of the same servers, so a server that changed in between can also move a count.

| verdict | rules v1 | rules v2 |
|---|---|---|
| WARN | 14 | 5 |
| INCONCLUSIVE | 0 | 5 |
| ALLOW | 11 | 15 |

| rule (servers where it raised the verdict to WARN or BLOCK) | v1 | v2 |
|---|---|---|
| outbound | 6 | 2 |
| poison.medium | 7 | 0 |
| probe | 5 | 0 |
| wk.churn | 6 | 7 |
| wk.drift | 2 | 3 |

## What drove the warnings

No bait canary left any of these servers. Nothing was blocked. The warnings come from: undeclared outbound data (7 servers; API-backed servers sending the synthesized query to their own vendor API, expected behaviour that the rule still surfaces), the poison.medium heuristics (0 servers; pattern hits: none; long honest descriptions and tools that mention API keys or tokens, so mostly false positives of these two heuristics), failed MCP handshakes (probe 5; servers that need credentials or arguments to start, so their tools were not inspected), and Wellknown history (wk.churn 11, wk.drift 3, wk.ownership 2).

Publishing rule: only ALLOW servers are named. Rows with WARN, BLOCK, UNKNOWN or errors are anonymized and list rule names only; an automated scan is not an accusation. Drift is often an ordinary new release.

| id | server | verdict | probe | seconds | rules (warn/block) | matches Wellknown |
|---|---|---|---|---|---|---|
| npm-server-1 | (withheld) | WARN | ok | 35.5 | wk.drift, wk.churn | no (drift) |
| npm-server-2 | (withheld) | WARN | ok | 48 | wk.drift | no (drift) |
| npm-server-3 | (withheld) | INCONCLUSIVE | init_failed | 85 | - | n/a |
| npm-server-4 | `mushi-mushi-mcp` | ALLOW | ok | 41.4 | - | n/a |
| npm-server-5 | (withheld) | INCONCLUSIVE | - | 32.4 | - | n/a |
| npm-server-6 | `internetdata-mcp` | ALLOW | ok | 72.4 | - | n/a |
| npm-server-7 | (withheld) | WARN | ok | 41.9 | wk.churn | yes |
| npm-server-8 | (withheld) | INCONCLUSIVE | init_failed | 42.5 | wk.churn | n/a |
| npm-server-9 | (withheld) | INCONCLUSIVE | init_failed | 41.6 | outbound, wk.churn | n/a |
| npm-server-10 | (withheld) | INCONCLUSIVE | init_failed | 37.9 | outbound, wk.churn | n/a |
| remote-1 | `execute-chroot-filesystem-jail-mcp` | ALLOW | ok | 11.8 | - | n/a |
| remote-2 | `github-audit-mcp` | ALLOW | ok | 7.9 | - | yes |
| remote-3 | (withheld) | WARN | ok | 18.8 | wk.churn | yes |
| remote-4 | `diogenesgateway-diogenes-database-intelligence-m` | ALLOW | ok | 14.4 | - | yes |
| remote-5 | `weather-with-attitude` | ALLOW | ok | 11.6 | - | yes |
| remote-6 | (withheld) | WARN | ok | 31.5 | wk.drift, wk.churn | no (drift) |
| remote-7 | `agentdiet-b2a-infrastructure-github-audit-coding-agent-githu` | ALLOW | ok | 8.6 | - | yes |
| remote-8 | `com-politicalcomms-docs` | ALLOW | ok | 9.1 | - | yes |
| remote-9 | `darshan0548-weather-mcp` | ALLOW | ok | 9 | - | yes |
| remote-10 | `fileion` | ALLOW | ok | 12.4 | - | yes |
| remote-11 | `seedbase-client` | ALLOW | ok | 12.4 | - | yes |
| remote-12 | `thx93-weather` | ALLOW | ok | 9.7 | - | yes |
| remote-13 | `agentsearch-agentsearchhq-com` | ALLOW | ok | 14 | - | yes |
| remote-14 | `global-weather-met-norway` | ALLOW | ok | 8.3 | - | yes |
| remote-15 | `neurarch-mcp` | ALLOW | ok | 14.2 | - | yes |
