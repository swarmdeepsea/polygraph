// Copy the generated benchmark files into web/data/ so the page reads them at runtime. Part of `npm run build`.
import { copyFileSync, existsSync, mkdirSync } from "node:fs";
mkdirSync("web/data", { recursive: true });
for (const f of ["benchmark.json", "benchmark-wellknown.json", "benchmark-wellknown-v1.json", "benchmark-external.json", "benchmark-deep.json"]) {
  if (existsSync(`docs/${f}`)) copyFileSync(`docs/${f}`, `web/data/${f}`);
}
console.log("web/data updated");
