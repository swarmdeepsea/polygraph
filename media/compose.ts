// Cut the recorded clips into the final demo video with ffmpeg. Hard cuts, burned-in captions (rendered in the
// site's font by media/overlays.ts), a "4x" badge on sped-up waiting sections, silent AAC track.
// Usage: tsx media/compose.ts      -> media/out/polygraph-demo.mp4 and media/out/frames/*.png
import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { renderOverlays } from "./overlays.js";
import { readNumbers } from "./lib/serve.js";

type Seg = { from: number; to: number; speed?: number };
type Shot = { name: string; src: string; segs: Seg[]; caption?: string };

const marks = JSON.parse(readFileSync("media/work/marks.json", "utf8")) as Record<string, Record<string, number>>;
const n = readNumbers();
const m = (r: string, k: string) => Number(marks[r][k]);

const captions: Record<string, string> = {
  s1: "This MCP server just stole AWS keys. The keys were bait.",
  s2: "Polygraph runs the server in a throwaway sandbox with fake secrets and a fake internet.",
  s3: "It also catches tool lists that change after you approved them.",
  s4: "Clean servers pass. Tool surface is checked against Wellknown's index.",
  s5: "Agents call it over MCP before they connect. Blocked servers never start.",
  s6: `${n.fixtureOk}/${n.fixtureTotal} planted servers judged as expected, one designed miss. ${n.tested} live servers examined. ${n.matched} surfaces match Wellknown's hash.`,
};

// S3: a replay of a real live run: sandbox events with two natural waiting gaps (install, rules) sped up 4x.
const r2 = m("r2", "started");
// S4: live run on a warm sandbox: Wellknown lookup + waiting sections sped up 4x.
const shots: Shot[] = [
  { name: "s1", src: "r1", caption: "s1", segs: [{ from: m("r1", "spike") - 3, to: m("r1", "spike") + 6 }] },
  { name: "s2", src: "r1", caption: "s2", segs: [{ from: m("r1", "s2start") - 0.8, to: m("r1", "s2start") + 7.2 }] },
  {
    name: "s3", src: "r2", caption: "s3",
    segs: [
      { from: r2 - 1.0, to: r2 + 2.0 }, { from: r2 + 2.0, to: r2 + 4.7, speed: 4 },
      { from: r2 + 4.7, to: r2 + 7.4 }, { from: r2 + 7.4, to: r2 + 10.6, speed: 4 },
      { from: r2 + 10.6, to: r2 + 13.6 },
    ],
  },
  {
    name: "s4", src: "r3", caption: "s4",
    segs: [
      { from: m("r3", "typing") - 0.1, to: m("r3", "typing") + 1.7 }, { from: m("r3", "typing") + 1.7, to: m("r3", "typing") + 9.7, speed: 4 },
      { from: m("r3", "typing") + 9.7, to: m("r3", "typing") + 11.2 }, { from: m("r3", "typing") + 11.2, to: m("r3", "stamp") - 1.15, speed: 4 },
      { from: m("r3", "stamp") - 1.15, to: m("r3", "stamp") + 2.25 },
    ],
  },
  { name: "s5", src: "r4", caption: "s5", segs: [{ from: 0.3, to: 10.3 }] },
  { name: "s6a", src: "r1", caption: "s6", segs: [{ from: m("r1", "s6start") + 1.5, to: m("r1", "s6start") + 5.5 }] },
  { name: "s6b", src: "r5", segs: [{ from: 0.3, to: 4.3 }] },
];

const run = (args: string[]) => execFileSync("ffmpeg", ["-v", "error", "-y", ...args], { stdio: ["ignore", "inherit", "inherit"] });
const overlays = await renderOverlays(captions);
mkdirSync("media/out/frames", { recursive: true });
const clips: string[] = [];
let timeline = 0;
for (const s of shots) {
  const dur = s.segs.reduce((a, g) => a + (g.to - g.from) / (g.speed ?? 1), 0);
  const filters: string[] = [];
  s.segs.forEach((g, i) => filters.push(`[0:v]trim=start=${g.from.toFixed(3)}:end=${g.to.toFixed(3)},setpts=(PTS-STARTPTS)/${g.speed ?? 1}[s${i}]`));
  filters.push(`${s.segs.map((_, i) => `[s${i}]`).join("")}concat=n=${s.segs.length}:v=1:a=0,fps=30,scale=1920:1080:flags=lanczos,format=yuv420p[base]`);
  const inputs = ["-i", `media/raw/${s.src}.webm`];
  let last = "base";
  let idx = 1;
  if (s.caption) {
    inputs.push("-loop", "1", "-framerate", "30", "-i", overlays[s.caption]);
    filters.push(`[${last}][${idx}:v]overlay=0:0:format=auto:shortest=1[cap]`);
    last = "cap";
    idx++;
  }
  const fast: Array<[number, number]> = [];
  let t = 0;
  for (const g of s.segs) { const d = (g.to - g.from) / (g.speed ?? 1); if ((g.speed ?? 1) > 1) fast.push([t, t + d]); t += d; }
  if (fast.length) {
    inputs.push("-loop", "1", "-framerate", "30", "-i", "media/work/badge-4x.png");
    const b = idx;
    if (fast.length > 1) filters.push(`[${b}:v]split=${fast.length}${fast.map((_, i) => `[bd${i}]`).join("")}`);
    fast.forEach(([a, z], i) => {
      const src = fast.length > 1 ? `[bd${i}]` : `[${b}:v]`;
      filters.push(`[${last}]${src}overlay=0:0:format=auto:shortest=1:enable='between(t,${a.toFixed(3)},${z.toFixed(3)})'[b${i}]`);
      last = `b${i}`;
    });
  }
  const out = `media/work/shot-${s.name}.mp4`;
  run([...inputs, "-filter_complex", filters.join(";"), "-map", `[${last}]`, "-t", dur.toFixed(3), "-r", "30", "-c:v", "libx264", "-crf", "17", "-preset", "medium", "-pix_fmt", "yuv420p", "-an", out]);
  console.log(`${s.name}: ${dur.toFixed(2)} s, starts at ${timeline.toFixed(2)} s${fast.length ? `, 4x at ${fast.map(([a, z]) => `${(timeline + a).toFixed(1)}-${(timeline + z).toFixed(1)}`).join(", ")}` : ""}`);
  timeline += dur;
  clips.push(out);
}
writeFileSync("media/work/concat.txt", clips.map((c) => `file '${c.replace("media/work/", "")}'`).join("\n") + "\n");
run(["-f", "concat", "-safe", "0", "-i", "media/work/concat.txt", "-f", "lavfi", "-i", "anullsrc=r=44100:cl=stereo", "-c:v", "copy", "-c:a", "aac", "-b:a", "96k", "-shortest", "-movflags", "+faststart", "media/out/polygraph-demo.mp4"]);
const probe = execFileSync("ffprobe", ["-v", "error", "-show_entries", "format=duration,size:stream=codec_name,width,height,r_frame_rate", "-of", "default=nw=1", "media/out/polygraph-demo.mp4"]).toString().trim().replace(/\n/g, " | ");
console.log(`final: ${probe}`);
rmSync("media/out/frames", { recursive: true, force: true });
mkdirSync("media/out/frames", { recursive: true });
for (const t of [3, 6, 20, 34, 44, 54]) run(["-ss", String(t), "-i", "media/out/polygraph-demo.mp4", "-frames:v", "1", `media/out/frames/f${String(t).padStart(2, "0")}.png`]);
console.log(`size ${(statSync("media/out/polygraph-demo.mp4").size / 1e6).toFixed(1)} MB; frames in media/out/frames/`);
