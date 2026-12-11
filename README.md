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
