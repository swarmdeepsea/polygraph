// Cover image: an HTML page in the site's look, screenshotted with Playwright.
// Usage: tsx media/cover.ts -> media/out/cover.png (1920x1080) and media/out/cover-1200x630.png (central crop)
import { statSync } from "node:fs";
import { chromium } from "playwright";
import { serveRoot } from "./lib/serve.js";

const srv = await serveRoot();
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1920, height: 1080 }, deviceScaleFactor: 1 });
await page.goto(`${srv.url}/media/pages/cover.html`);
await page.evaluate(() => document.fonts.ready);
await page.waitForTimeout(300);
await page.screenshot({ path: "media/out/cover.png" });
await page.screenshot({ path: "media/out/cover-1200x630.png", clip: { x: 360, y: 225, width: 1200, height: 630 } });
await browser.close();
srv.close();
for (const f of ["cover.png", "cover-1200x630.png"]) console.log(f, (statSync(`media/out/${f}`).size / 1e6).toFixed(2), "MB");
