// Render transparent caption and badge PNGs (1920x1080) with Playwright, in the site's fonts and palette.
// Usage: tsx media/overlays.ts   (writes media/work/caption-*.png and badge-4x.png from media/shots.json captions)
import { mkdirSync, writeFileSync } from "node:fs";
import { chromium } from "playwright";
import { serveRoot } from "./lib/serve.js";

export async function renderOverlays(captions: Record<string, string>) {
  mkdirSync("media/work", { recursive: true });
  const srv = await serveRoot();
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: 1920, height: 1080 } });
  const out: Record<string, string> = {};
  for (const [name, text] of Object.entries(captions)) {
    await page.goto(`${srv.url}/media/lib/caption.html?t=${encodeURIComponent(text)}`);
    await page.evaluate(() => document.fonts.ready);
    const lines = await page.evaluate(() => Math.round((document.getElementById("c")!.getBoundingClientRect().height - 34) / 55));
    if (lines > 2) throw new Error(`caption ${name} needs ${lines} lines (max 2): ${text}`);
    const file = `media/work/caption-${name}.png`;
    await page.screenshot({ path: file, omitBackground: true });
    out[name] = file;
  }
  await page.goto(`${srv.url}/media/lib/badge.html?t=4x`);
  await page.evaluate(() => document.fonts.ready);
  await page.screenshot({ path: "media/work/badge-4x.png", omitBackground: true });
  await browser.close();
  srv.close();
  writeFileSync("media/work/overlays.json", JSON.stringify(out, null, 2));
  return out;
}
