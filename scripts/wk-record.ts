// Record real Wellknown responses once for offline tests and the hash research (test/data/wellknown/).
import { writeFileSync } from "node:fs";
import { WellknownClient } from "../src/wellknown.js";

const wk = new WellknownClient();
const D = "test/data/wellknown";
const save = (name: string, v: unknown) => writeFileSync(`${D}/${name}.json`, JSON.stringify(v, null, 2) + "\n");
const s = await wk.search({ q: "filesystem", protocol: "mcp", status: "live", limit: 20 });
save("search-filesystem", s);
const npm = s!.results.find((r) => r.packageFacts?.registry === "npm");
const remote = s!.results.find((r) => r.primaryEndpointUrl && !r.packageFacts);
console.log("hits", s!.count, "of", s!.total, "| npm:", npm?.handle, npm?.packageFacts?.name, "| remote:", remote?.handle, remote?.primaryEndpointUrl);
for (const [label, h] of [["npm", npm?.handle], ["remote", remote?.handle]] as const) {
  if (!h) continue;
  const rec = await wk.agent(h);
  const tools = await wk.tools(h);
  const hist = await wk.history(h);
  const st = await wk.status(h);
  save(`${label}-record`, rec);
  save(`${label}-tools`, tools);
  save(`${label}-history`, hist);
  save(`${label}-status`, st);
  console.log(label, h, "record keys", Object.keys(rec ?? {}).join(","), "| tools", tools?.current?.toolCount, tools?.current?.hash, "hidden", tools?.current?.hiddenText?.level, "| history", hist?.events.length, JSON.stringify(hist?.kinds), "| status", st?.status);
}
console.log("requests", wk.requests);
