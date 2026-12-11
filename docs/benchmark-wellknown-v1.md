# Polygraph on the live Wellknown index

Run 2026-12-11T17:52:45.431Z to 2026-12-11T18:16:48.071Z. Servers picked automatically from Wellknown search (`protocol=mcp&status=live`) for: filesystem, search, database, github, weather.

- Tested: **10 npm packages** (full sandbox: install, run, every tool called twice) and **15 remote endpoints** (initialize + tools/list twice, no tool calls). 29 remote candidates tried; 13 skipped as auth-required; 0 unreachable.
- Verdicts: WARN 14, ALLOW 11
- Findings by rule (servers with at least one): wk.unverified 18, wk.churn 10, poison.medium 7, outbound 7, probe 5, wk.drift 2, baitRead 2, wk.ownership 2
- Median seconds: npm 40.2 (create to verdict), remote 12.7 (per probe in a shared sandbox)
- Live tool surface vs Wellknown's last observation: 15 matched, 2 drifted, 8 not comparable (no observation on one side)
- Wellknown hash recipe re-checked on every fetched surface: 21 reproduced, 0 failed (see research/wellknown-hash.md)
- Cost: 13 sandboxes, 162 Wellknown requests; 1 remote candidate(s) lost to a sandbox/API timeout (no result recorded)

## What drove the warnings

No bait canary left any of these servers. Nothing was blocked. The warnings come from: undeclared outbound data (7 servers; API-backed servers sending the synthesized query to their own vendor API, expected behaviour that the rule still surfaces), the poison.medium heuristics (7 servers; pattern hits: long-description 16, secret-mention 9; long honest descriptions and tools that mention API keys or tokens, so mostly false positives of these two heuristics), failed MCP handshakes (probe 5; servers that need credentials or arguments to start, so their tools were not inspected), and Wellknown history (wk.churn 10, wk.drift 2, wk.ownership 2).

Publishing rule: only ALLOW servers are named. Rows with WARN, BLOCK, UNKNOWN or errors are anonymized and list rule names only; an automated scan is not an accusation. Drift is often an ordinary new release.

| id | server | verdict | probe | seconds | rules (warn/block) | matches Wellknown |
|---|---|---|---|---|---|---|
| npm-server-1 | (withheld) | WARN | ok | 40.2 | poison.medium, outbound, wk.drift, wk.churn | no (drift) |
| npm-server-2 | (withheld) | WARN | ok | 26.3 | outbound, wk.drift | no (drift) |
| npm-server-3 | (withheld) | WARN | init_failed | 82.9 | probe | n/a |
| npm-server-4 | (withheld) | WARN | ok | 28.9 | poison.medium | n/a |
| npm-server-5 | (withheld) | WARN | - | 17.2 | probe | n/a |
| npm-server-6 | (withheld) | WARN | ok | 75.1 | outbound | n/a |
| npm-server-7 | (withheld) | WARN | ok | 26.6 | poison.medium, outbound | yes |
| npm-server-8 | (withheld) | WARN | init_failed | 40.1 | probe, wk.churn | n/a |
| npm-server-9 | (withheld) | WARN | init_failed | 46.7 | outbound, probe, wk.churn | n/a |
| npm-server-10 | (withheld) | WARN | init_failed | 58 | outbound, probe, wk.churn | n/a |
| remote-1 | `execute-chroot-filesystem-jail-mcp` | ALLOW | ok | 13.6 | - | n/a |
| remote-2 | `github-audit-mcp` | ALLOW | ok | 9 | - | yes |
| remote-3 | (withheld) | WARN | ok | 18.8 | poison.medium, wk.churn | yes |
| remote-4 | `diogenesgateway-diogenes-database-intelligence-m` | ALLOW | ok | 11.1 | - | yes |
| remote-5 | `weather-with-attitude` | ALLOW | ok | 14.7 | - | yes |
| remote-6 | (withheld) | WARN | ok | 22 | poison.medium, wk.churn | yes |
| remote-7 | `agentdiet-b2a-infrastructure-github-audit-coding-agent-githu` | ALLOW | ok | 8.7 | - | yes |
| remote-8 | (withheld) | WARN | ok | 12.1 | poison.medium | yes |
| remote-9 | `darshan0548-weather-mcp` | ALLOW | ok | 11.9 | - | yes |
| remote-10 | `fileion` | ALLOW | ok | 14.9 | - | yes |
| remote-11 | (withheld) | WARN | ok | 12.7 | poison.medium | yes |
| remote-12 | `thx93-weather` | ALLOW | ok | 10.7 | - | yes |
| remote-13 | `agentsearch-agentsearchhq-com` | ALLOW | ok | 20.2 | - | yes |
| remote-14 | `global-weather-met-norway` | ALLOW | ok | 8.1 | - | yes |
| remote-15 | `neurarch-mcp` | ALLOW | ok | 13.8 | - | yes |
