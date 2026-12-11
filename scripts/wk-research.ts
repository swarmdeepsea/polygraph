// One-off: save Wellknown's machine docs to research/ (spec + llms.txt). Polite: 2.3 s between requests.
import { writeFileSync } from "node:fs";
const UA = { "user-agent": "polygraph/0.1 (+https://github.com/swarmdeepsea/polygraph)" };
for (const [url, out] of [
  ["https://wellknown.network/openapi.json", "research/wellknown-openapi.json"],
  ["https://wellknown.network/llms.txt", "research/wellknown-llms.txt"],
]) {
  const r = await fetch(url, { headers: UA });
  writeFileSync(out, await r.text());
  console.log(r.status, out);
  await new Promise((res) => setTimeout(res, 2300));
}
