# Submission media

Everything here is generated from the real product. Nothing is mocked: the video records the live site
(https://polygraph-check.fly.dev) with Playwright and a Playwright-rendered terminal that replays the real stdout of
`npm run demo:agent`; the slides and the video's last caption read their numbers from `docs/benchmark*.json`.

Needs: Node 22, `npm install`, Playwright's Chromium (`npx playwright install chromium`) and `ffmpeg` on the PATH.
Run everything from the repository root. Outputs land in `media/out/`; raw recordings and working files go to
`media/raw/` and `media/work/` (git-ignored).

| Asset | Regenerate |
|---|---|
| Real agent output used by the terminal shot | `npm run -s demo:agent > media/assets/demo-agent-stdout.txt` (about 2 minutes, 4 sandboxes) |
| Raw shots (live site and local pages) | `npx tsx media/record.ts all` (or `r1` home page, report and numbers; `r2` rug-pull; `r3` Wellknown subject; `r4` terminal; `r5` end card). `r2` and `r3` wait 45 s for the site's warm sandbox: set `WARM_WAIT_MS` to change it, `WK_TARGET` to change the handle typed in `r3` |
| Demo video `media/out/polygraph-demo.mp4` | `npx tsx media/compose.ts` (cuts, 4x segments with badge, captions, silent AAC track, and the check frames in `media/out/frames/`) |
| Cover `media/out/cover.png` and `cover-1200x630.png` | `npx tsx media/cover.ts` |
| Slides `media/out/polygraph-slides.pdf` | `npx tsx media/slides.ts` (also writes a PNG preview per slide to `media/work/`) |

Notes

- `record.ts` writes the seconds at which things happened (first spike, stamp, report) to `media/work/marks.json`;
  `compose.ts` cuts from those marks, so a re-recorded shot is cut correctly without editing times.
- Live shots depend on the site's state. A result cached on the server (6 hours) is replayed by the page and labelled
  "Cached result", which is what the S3 shot shows. The site allows 6 live examinations per hour per visitor.
- Captions are rendered as transparent PNGs in the site's own font (`media/lib/caption.html`), ink on paper at 92%.
- The report screenshot on slide 4 (`media/assets/report-block.png`) is taken from the live page at the end of `r1`.
