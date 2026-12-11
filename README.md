# Polygraph

A lie-detector for MCP servers: Polygraph runs an untrusted server inside a throwaway cloud sandbox seeded with bait secrets and wired to a fake internet, and blocks it if any canary leaves the process.

Built entirely during Agent Stack 48 (11-13 Dec 2026).

## Current state

The sandbox engine: bait secrets with unique canaries, a DNS sinkhole, a TLS-intercepting network sinkhole (per-sandbox CA), iptables redirection for the suspect user, and a verdict (`BLOCK` / `WARN` / `ALLOW`) with the captured request as evidence. It is proven with a scripted fake thief and an honest control script.

## Run the smoke test

```sh
cp .env.example .env   # add your SANDCOVERY_API_KEY
npm install
npm run build && npm test
npm run smoke          # expects thief: BLOCK, honest: ALLOW
```

The latest recorded smoke run is in `docs/smoke-run.txt`.

## Layout

- `src/sandcovery.ts`: Sandcovery API client (`withSandbox` always destroys).
- `src/bait.ts`: bait files and env vars with unique `PGC…` canaries, plus `findCanaries` (raw, base64, base64url, hex, URL-encoded, reversed, and truncated fragments).
- `src/engine.ts`: `runInSandbox({command, allowHosts})`: create, bootstrap, run as user `suspect`, collect DNS/network/strace evidence, extract leaks.
- `src/verdict.ts`: `BLOCK` / `WARN` / `ALLOW` with quoted evidence.
- `sandbox/`: what runs inside the box: `bootstrap.sh`, `dns-sink.js`, `net-sink.js`, `run-suspect.sh`, `fixtures/`.

Debugging against one long-lived sandbox: `npx tsx scripts/debug.ts create | boot <id> | run <id> <cmd> | exec <id> <cmd> | destroy <id> | list`. Local sink check without a sandbox: `sh scripts/local-sink-test.sh`.
