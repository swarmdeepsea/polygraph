// Tiny static server over the repository root, so local pages can load the site's fonts and data by URL.
import { createServer } from "node:http";
import { existsSync, readFileSync, statSync } from "node:fs";
import { extname, join, normalize, sep } from "node:path";
import { ROOT } from "../../src/paths.js";

const TYPES: Record<string, string> = { ".html": "text/html; charset=utf-8", ".css": "text/css", ".js": "text/javascript", ".json": "application/json", ".woff2": "font/woff2", ".txt": "text/plain; charset=utf-8", ".png": "image/png", ".svg": "image/svg+xml" };

export async function serveRoot(): Promise<{ url: string; close: () => void }> {
  const srv = createServer((req, res) => {
    const p = decodeURIComponent((req.url ?? "/").split("?")[0]);
    const file = normalize(join(ROOT, p));
    if (!file.startsWith(ROOT + sep) || !existsSync(file) || !statSync(file).isFile()) return void res.writeHead(404).end();
    res.writeHead(200, { "content-type": TYPES[extname(file)] ?? "application/octet-stream", "cache-control": "no-store" });
    res.end(readFileSync(file));
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  const port = (srv.address() as { port: number }).port;
  return { url: `http://127.0.0.1:${port}`, close: () => srv.close() };
}

/** Numbers shown in the media, read from the generated benchmark files (never typed by hand). */
export function readNumbers() {
  const b = JSON.parse(readFileSync(join(ROOT, "docs", "benchmark.json"), "utf8"));
  const w = JSON.parse(readFileSync(join(ROOT, "docs", "benchmark-wellknown.json"), "utf8"));
  const w1 = JSON.parse(readFileSync(join(ROOT, "docs", "benchmark-wellknown-v1.json"), "utf8"));
  const fixtures = b.rows.filter((r: { target: string }) => r.target.startsWith("fixture:"));
  const miss = fixtures.find((r: { status: string }) => r.status === "expected miss");
  const s = w.summary;
  return {
    fixtureOk: b.fixtureOk as number,
    fixtureTotal: b.fixtures as number,
    fixtureMissName: miss ? String(miss.target).replace("fixture:", "") : null,
    fixtureMisses: fixtures.filter((r: { status: string }) => r.status === "expected miss").map((r: { target: string }) => String(r.target).replace("fixture:", "")) as string[],
    fixtureRows: fixtures as Array<{ target: string; expected: string; got: string; status: string }>,
    realRows: b.rows.filter((r: { target: string }) => r.target.startsWith("npm:")) as Array<{ target: string; got: string }>,
    tested: s.tested.npm + s.tested.remote,
    testedNpm: s.tested.npm as number,
    testedRemote: s.tested.remote as number,
    v1: w1.summary.byVerdict as Record<string, number>,
    v2: s.byVerdict as Record<string, number>,
    matched: s.wellknownSurface.matched as number,
    drifted: s.wellknownSurface.drifted as number,
    hashOk: s.hashRecipe.reproduced as number,
    hashTotal: (s.hashRecipe.reproduced + s.hashRecipe.failed) as number,
    medianNpm: s.medianSeconds.npm as number,
    medianRemote: s.medianSeconds.remote as number,
    fixtureMedian: b.median as number,
    external: existsSync(join(ROOT, "docs", "benchmark-external.json")) ? JSON.parse(readFileSync(join(ROOT, "docs", "benchmark-external.json"), "utf8")) as { caught: number; total: number; rows: Array<{ name: string; caught: boolean }> } : null,
    deep: existsSync(join(ROOT, "docs", "benchmark-deep.json")) ? JSON.parse(readFileSync(join(ROOT, "docs", "benchmark-deep.json"), "utf8")).rows as Array<{ target: string; default: { verdict: string } | null; deep: { verdict: string } }> : [],
  };
}
