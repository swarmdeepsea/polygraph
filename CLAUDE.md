# Polygraph: rules for workers

- Do only what your task brief lists. No extra features, no speculative refactors.
- Stack: Node >= 20, TypeScript, ESM. Allowed devDependencies: `typescript`, `tsx`, `vitest`, `@types/node`. No runtime dependencies unless a brief explicitly allows one. Allowed so far (T03): `@modelcontextprotocol/sdk` and `zod`, for `src/mcp-server.ts` and `examples/` only.
- Code that runs inside the sandbox (`sandbox/`) is plain dependency-free CommonJS JavaScript or POSIX sh.
- Before finishing, run `npm run build && npm test`; both must pass.
- Never commit secrets. `.env` is gitignored; never print it, log it, or put it in test output.
- Commit small and often with plain one-line messages. Never squash.
- NO attribution lines in commits: no Co-Authored-By, no "Generated with", no session links.
- If a step is blocked twice, stop that step, do not fake or mock a result, finish independent work, and report.

## Report format (end of every task)

```
TASK: <id>
STATUS: done | blocked
FILES CHANGED: ...
COMMANDS RUN + RESULT: ...
ACCEPTANCE CHECKS: each pass/fail
NOTES: ...
```
