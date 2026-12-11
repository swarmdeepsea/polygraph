# Reproducing Wellknown's tool-surface hash

Wellknown's `/api/v1/agents/<handle>/tools` returns `current.hash` with the note: "hashed order-independently over name, title, description, input/output schema and annotations". No exact recipe is published. I tried 49 candidate canonicalizations (`scripts/wk-hash-research.ts`) against Wellknown's own `current.tools` and `current.hash`, offline.

## Result: reproduced

Recipe (`wellknownSurfaceHash()` in `src/rules/rugpull.ts`):

1. For each tool, keep the fields `name`, `title`, `description`, `inputSchema`, `outputSchema`, `annotations` whose value is not null/undefined.
2. Serialize that object as canonical JSON: object keys sorted recursively, arrays in their original order, no whitespace.
3. sha256 (hex) of each tool's canonical JSON.
4. Sort the per-tool hex digests, join them with `\n`, and sha256 the result (hex).

## Evidence

Exact match of `current.hash` on every server tested (`scripts/wk-hash-verify.ts` over the recorded `filesystem` search, 11 Wellknown requests, 11 Dec 2026):

| handle | tools | recipes that matched |
|---|---|---|
| `com-politicalcomms-docs` | 3 | omit |
| `fileion` | 12 | omit |
| `ironshard-object-storage-sandbox` | 9 | omit, null, empty |
| `neurarch-mcp` | 19 | omit |
| `directory` | 3 | omit |
| `findabis` | 25 | omit, null, empty |

6 of 6 servers match with the recipe above (the "omit" variant). For two servers, variants that write missing fields as `null` or `""` also matched because those tools define all six fields; only the omit variant matched all six.

Polygraph therefore compares its own live `tools/list` with Wellknown's last observation by hash equality first (`wk.drift` in `src/rules/wellknown.ts`), and computes the field diff only when the hashes differ.

Second check: the live-index benchmark (`npm run bench:wk`, 11 Dec 2026) re-ran the recipe on every server whose record had an observed surface: **21 of 21 reproduced, 0 failed** (`hashRecipe` in `docs/benchmark-wellknown.json`). In the same run, 15 servers' live `tools/list` (fetched by Polygraph from inside a sandbox) hashed to exactly Wellknown's observed hash, so the recipe also holds for surfaces Polygraph observes itself, not only for Wellknown's own copy.

Polygraph's own `toolSurfaceHash()` (one sha256 over a name-sorted array of canonical tools) is a different recipe, used for its rug-pull pinning. Both are order-independent.
