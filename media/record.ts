// Record the demo shots with Playwright (recordVideo, 1920x1080, deviceScaleFactor 1) from the REAL live site
// and from local pages that replay real captured output. Writes media/raw/<name>.webm and merges marks into
// media/work/marks.json (seconds since each recording started).
// Usage: tsx media/record.ts r1 r2 r3 r4 r5   (or "all")
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { type Page, chromium } from "playwright";
import { serveRoot } from "./lib/serve.js";

const SITE = process.env.SITE ?? "https://polygraph-check.fly.dev";
const WARM_WAIT_MS = Number(process.env.WARM_WAIT_MS ?? 45000);
const MARKS = "media/work/marks.json";
const args = process.argv.slice(2);
const want = new Set(args.length === 0 || args.includes("all") ? ["r1", "r2", "r3", "r4", "r5"] : args);
mkdirSync("media/raw", { recursive: true });
mkdirSync("media/work", { recursive: true });
mkdirSync("media/assets", { recursive: true });

const marks: Record<string, Record<string, number | string>> = existsSync(MARKS) ? JSON.parse(readFileSync(MARKS, "utf8")) : {};
const save = () => writeFileSync(MARKS, JSON.stringify(marks, null, 2));
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function shot(name: string, fn: (page: Page, mark: (k: string, v?: number | string) => void) => Promise<void>) {
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ viewport: { width: 1920, height: 1080 }, deviceScaleFactor: 1, recordVideo: { dir: `media/work/rec-${name}`, size: { width: 1920, height: 1080 } } });
  const page = await ctx.newPage();
  const t0 = Date.now();
  const m: Record<string, number | string> = {};
  marks[name] = m;
  const mark = (k: string, v?: number | string) => { m[k] = v ?? Math.round(((Date.now() - t0) / 1000) * 100) / 100; console.log(`  ${name} ${k} = ${m[k]}`); };
  page.on("pageerror", (e) => console.log(`  ${name} page error: ${e}`));
  page.on("response", async (r) => {
    if (r.url().endsWith("/api/check")) { try { const j = await r.json(); m.apiCheck = JSON.stringify({ status: r.status(), warm: j.warm, cached: j.cached, error: j.error }); console.log(`  ${name} /api/check ${m.apiCheck}`); } catch { /* ignore */ } }
  });
  try {
    await fn(page, mark);
  } finally {
    m.recordedSeconds = Math.round(((Date.now() - t0) / 1000) * 100) / 100;
    const video = page.video();
    await ctx.close();
    await browser.close();
    if (video) renameSync(await video.path(), `media/raw/${name}.webm`);
    save();
  }
}

/** Click, wait for the stage the UI shows for this subject name, then for the stamp and the report. */
async function examine(page: Page, subject: string, mark: (k: string, v?: number | string) => void) {
  await page.waitForFunction((s) => document.getElementById("subject-name")!.textContent === s, subject, { timeout: 60000 });
  mark("started");
  await page.waitForSelector("#stamp.on", { timeout: 150000 });
  mark("stamp");
  await page.waitForSelector("#report:not([hidden])", { timeout: 30000 });
  mark("report");
}

if (want.has("r1")) {
  console.log("r1: home page autoplay replay, report, numbers");
  await shot("r1", async (page, mark) => {
    await page.goto(SITE, { waitUntil: "domcontentloaded" });
    mark("load");
    await page.waitForSelector("#log li.hit", { timeout: 60000 });
    mark("spike");
    await page.waitForSelector("#stamp.on", { timeout: 60000 });
    mark("stamp");
    await page.waitForSelector("#report:not([hidden])", { timeout: 60000 });
    mark("report");
    await sleep(1500);
    mark("s2start");
    await page.evaluate(() => window.scrollTo({ top: document.getElementById("report")!.offsetTop - 70, behavior: "smooth" }));
    await sleep(6500);
    mark("s2end");
    mark("s6start");
    await page.evaluate(() => window.scrollTo({ top: document.getElementById("numbers")!.offsetTop - 50, behavior: "smooth" }));
    await sleep(6000);
    mark("s6end");
    await page.evaluate(() => window.scrollTo({ top: document.getElementById("report")!.offsetTop - 70 }));
    await page.locator("#report").screenshot({ path: "media/assets/report-block.png" });
  });
}

if (want.has("r2")) {
  console.log("r2: live rug-pull check");
  await shot("r2", async (page, mark) => {
    await page.goto(SITE, { waitUntil: "domcontentloaded" });
    await sleep(WARM_WAIT_MS); // the page view pre-creates a warm sandbox; give it time to boot
    await page.locator('button[data-target="fixture:rug-pull"]').scrollIntoViewIfNeeded();
    await sleep(800);
    mark("click");
    await page.locator('button[data-target="fixture:rug-pull"]').click();
    await examine(page, "rug-pull", mark);
    await sleep(2500);
  });
}

if (want.has("r3")) {
  console.log("r3: live Wellknown subject");
  await shot("r3", async (page, mark) => {
    await page.goto(SITE, { waitUntil: "domcontentloaded" });
    await sleep(WARM_WAIT_MS);
    await page.locator("#target").scrollIntoViewIfNeeded();
    await sleep(500);
    mark("typing");
    await page.locator("#target").click();
    await page.keyboard.type(process.env.WK_TARGET ?? "wk:fileion", { delay: 55 });
    await sleep(300);
    mark("click");
    await page.keyboard.press("Enter");
    await examine(page, process.env.WK_TARGET ?? "wk:fileion", mark);
    // let the subject card scroll into view with the stamp
    await page.evaluate(() => window.scrollTo({ top: 0 }));
    await sleep(3000);
  });
}

const srv = await serveRoot();
if (want.has("r4")) {
  console.log("r4: terminal replay of the real demo:agent output");
  await shot("r4", async (page, mark) => {
    await page.goto(`${srv.url}/media/pages/terminal.html`);
    mark("start");
    await page.waitForSelector("body[data-done]", { timeout: 40000 });
    mark("typed");
    await sleep(2500);
  });
}
if (want.has("r5")) {
  console.log("r5: end card");
  await shot("r5", async (page, mark) => {
    await page.goto(`${srv.url}/media/pages/endcard.html`);
    await page.evaluate(() => document.fonts.ready);
    mark("start");
    await sleep(5000);
  });
}
srv.close();
console.log("done");
