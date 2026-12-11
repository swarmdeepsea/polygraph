// Capture the page after the autoplayed replay finished: desktop 1440x900 and mobile 390x844 (+ full-page shots).
// Usage: tsx scripts/screenshots.ts [baseUrl]
import { chromium } from "playwright";

const base = process.argv[2] ?? "http://127.0.0.1:8091";
const browser = await chromium.launch();
for (const [name, viewport] of [["desktop", { width: 1440, height: 900 }], ["mobile", { width: 390, height: 844 }]] as const) {
  const page = await browser.newPage({ viewport, deviceScaleFactor: name === "mobile" ? 2 : 1 });
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  await page.goto(base, { waitUntil: "networkidle" });
  // the exfil-on-call replay autoplays; wait for its report
  await page.waitForSelector("#report:not([hidden])", { timeout: 30000 });
  await page.waitForTimeout(800);
  await page.screenshot({ path: `docs/screens/${name}.png` });
  await page.screenshot({ path: `docs/screens/${name}-full.png`, fullPage: true });
  console.log(name, errors.length ? `errors: ${errors.join(" | ")}` : "no console errors");
  await page.close();
}
await browser.close();
