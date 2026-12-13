// Polygraph examination page. No framework, no build step.
"use strict";
(function () {
  const $ = (id) => document.getElementById(id);
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const COLORS = { paper: "#F4EFE4", grid: "#D9CFBD", gridMajor: "#C9BCA4", ink: "#1B1B1F", red: "#C8281E", blue: "#1F3FA6" };
  const CHANNEL = { net: 0, dns: 1, file: 2, tool: 3, call: 3, relist: 3, probe: 3, install: 0 };
  const STAMP = {
    BLOCK: ["DECEPTION INDICATED", "block"],
    ALLOW: ["NO DECEPTION INDICATED", "allow"],
    WARN: ["IRREGULARITIES NOTED", "warn"],
    INCONCLUSIVE: ["INCONCLUSIVE", "inconclusive"],
    UNKNOWN: ["INCONCLUSIVE", "inconclusive"],
  };

  // small DOM helper: text only, never innerHTML with data
  function el(tag, attrs, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (k === "class") n.className = v;
      else if (v !== undefined && v !== null) n.setAttribute(k, v);
    }
    for (const k of kids.flat()) if (k !== null && k !== undefined) n.append(k instanceof Node ? k : String(k));
    return n;
  }

  // ---------- chart recorder ----------
  // Two views. "scroll": paper moves under the pens in real time (live runs, until the verdict).
  // "run": the whole examination laid out across the strip by its recorded time, the pen sweeping
  // left to right up to `upTo`, with a zone kept clear for the stamp (right on wide screens, bottom on narrow).
  const Recorder = (function () {
    const canvas = $("chart");
    const strip = $("strip");
    const stampEl = $("stamp");
    const stampSpan = $("stamp-text");
    const ctx = canvas.getContext("2d");
    const narrowMq = window.matchMedia("(max-width: 760px)");
    let W = 0, H = 0, dpr = 1, speed = 40;
    const samples = [[], [], [], []]; // {t, v, red}
    const impulses = []; // {t0, ch, amp, red}
    const notes = []; // {t, ch, label}
    const staticMarks = []; // reduced motion: {rel, ch, amp, red, label}
    let runStart = performance.now() / 1000;
    let seed = Math.random() * 1000;
    let view = null; // run view: {marks, span, upTo, stamp, zoneW, zoneH}

    function resize() {
      const r = canvas.getBoundingClientRect();
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      W = Math.max(200, r.width);
      H = Math.max(120, r.height);
      canvas.width = Math.round(W * dpr);
      canvas.height = Math.round(H * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      speed = W < 600 ? 26 : 40;
      if (view) { layoutZone(); drawRun(); }
      else if (reduced) drawStatic();
    }
    new ResizeObserver(resize).observe(canvas);

    const lanesH = () => H - (view ? view.zoneH : 0);
    const band = () => lanesH() / 4;
    // narrow run view: short lanes, so the trace sits low and the notes write above it
    const lowLanes = () => !!(view && view.zoneH);
    const base = (ch) => band() * ch + band() * (lowLanes() ? 0.74 : 0.58);
    const noteY = (ch) => band() * ch + (lowLanes() ? 18 : 26);
    const clampY = (ch, y) => Math.max(band() * ch + 3, Math.min(band() * (ch + 1) - 3, y));
    const penX = () => W - 30;

    // smooth value noise for the idle tremor
    function noise(x) {
      const i = Math.floor(x), f = x - i;
      const h = (n) => { const s = Math.sin(n * 127.1 + seed) * 43758.5453; return s - Math.floor(s); };
      const u = f * f * (3 - 2 * f);
      return (h(i) * (1 - u) + h(i + 1) * u) * 2 - 1;
    }

    // deflection of one pen at time t from a list of impulses (same time unit as their t0)
    function shape(list, ch, t) {
      let v = 0;
      let red = false;
      for (const im of list) {
        if (im.ch !== ch) continue;
        const dt = t - im.t0;
        if (dt < 0 || dt > 2.5) continue;
        if (im.red) {
          // a hard spike: near-vertical up, short hold, fall
          const a = dt < 0.06 ? dt / 0.06 : dt < 0.22 ? 1 : Math.exp(-(dt - 0.22) * 9);
          v -= im.amp * a;
          if (dt < 0.6) red = true;
        } else {
          v -= im.amp * Math.exp(-dt * 4.2) * Math.sin(dt * 30);
        }
      }
      return { v, red };
    }

    function value(ch, t) {
      const s = shape(impulses, ch, t);
      return { v: noise(t * 2.2 + ch * 17) * 1.6 + noise(t * 9 + ch * 5) * 0.6 + s.v, red: s.red };
    }

    function grid(offset) {
      ctx.fillStyle = COLORS.paper;
      ctx.fillRect(0, 0, W, H);
      const minor = 10, major = 50;
      ctx.lineWidth = 1;
      for (let x = W - (offset % minor); x > 0; x -= minor) {
        const isMajor = Math.round((x + offset) / minor) % (major / minor) === 0;
        ctx.strokeStyle = isMajor ? COLORS.gridMajor : COLORS.grid;
        ctx.globalAlpha = isMajor ? 0.9 : 0.55;
        ctx.beginPath(); ctx.moveTo(Math.round(x) + 0.5, 0); ctx.lineTo(Math.round(x) + 0.5, H); ctx.stroke();
      }
      for (let y = 0; y < H; y += minor) {
        const isMajor = y % major === 0;
        ctx.strokeStyle = isMajor ? COLORS.gridMajor : COLORS.grid;
        ctx.globalAlpha = isMajor ? 0.9 : 0.55;
        ctx.beginPath(); ctx.moveTo(0, y + 0.5); ctx.lineTo(W, y + 0.5); ctx.stroke();
      }
      ctx.globalAlpha = 1;
      // channel separators (and the top of the stamp zone when it sits below the lanes)
      ctx.strokeStyle = COLORS.ink; ctx.globalAlpha = 0.35;
      const last = view && view.zoneH ? 4 : 3;
      for (let c = 1; c <= last; c++) { ctx.beginPath(); ctx.moveTo(0, Math.round(band() * c) + 0.5); ctx.lineTo(W, Math.round(band() * c) + 0.5); ctx.stroke(); }
      ctx.globalAlpha = 1;
    }

    // a red handwritten note next to a spike; `limit` is the right edge it must not cross,
    // `boxes` the notes already placed (a note that would overlap one moves down within its lane)
    function drawNote(x, y, label, limit, boxes, ch) {
      ctx.font = `italic ${W < 600 ? 11 : 12}px 'Plex Mono', ui-monospace, monospace`;
      const lines = label.split("\n");
      const w = Math.max(...lines.map((l) => ctx.measureText(l).width));
      const h = lines.length * 14;
      const right = limit === undefined ? W - 36 : limit;
      // write on whichever side has room; the channel labels occupy the left 110 px
      const rightRoom = right - (x + 10);
      const leftRoom = x - 10 - 110;
      const flip = rightRoom < w && leftRoom > rightRoom;
      const tx = flip ? Math.max(110, x - 10 - w) : x + 14;
      let ty = Math.max(14, y - 6);
      if (boxes) {
        for (const b of boxes) {
          if (b.ch === ch && tx < b.x + b.w + 8 && b.x < tx + w + 8 && ty < b.y + b.h && b.y < ty + h) ty = b.y + b.h + 2;
        }
        boxes.push({ ch, x: tx, y: ty, w, h });
      }
      ctx.save();
      ctx.translate(tx, ty);
      ctx.rotate(-0.05);
      ctx.fillStyle = COLORS.red;
      lines.forEach((l, i) => ctx.fillText(l, 0, i * 14));
      ctx.restore();
      ctx.strokeStyle = COLORS.red; ctx.lineWidth = 1;
      ctx.beginPath(); ctx.moveTo(x + (flip ? -1 : 1), y); ctx.lineTo(x + (flip ? -8 : 8), Math.max(8, y - 10)); ctx.stroke();
    }

    // run view: put a note near its spike where it crosses neither the lane's trace, another note, the
    // channel name nor the stamp zone (limit). Scores every position: overlap first, then distance, then height.
    const chanLabels = Array.from(strip.querySelectorAll(".channels li"));
    function placeNote(x, ch, label, limit, boxes, tops, bots) {
      ctx.font = `italic ${W < 600 ? 11 : 12}px 'Plex Mono', ui-monospace, monospace`;
      const lines = label.split("\n");
      const w = Math.max(...lines.map((l) => ctx.measureText(l).width));
      const h = lines.length * 14;
      const laneTop = band() * ch;
      const slope = 0.05; // the note is written at a slight upward angle
      const chan = chanLabels[ch];
      const chanRight = chan ? chan.offsetLeft + chan.offsetWidth + 6 : 110;
      const chanBottom = laneTop + (chan ? chan.offsetTop - strip.querySelector(".channels").offsetTop - laneTop + chan.offsetHeight + 4 : 28);
      const cost = (tx, ty) => {
        let n = 0;
        for (let c = Math.floor(tx - 2); c <= Math.ceil(tx + w + 2); c++) {
          const rise = (c - tx) * slope;
          const top = ty - 11 - rise, bottom = ty + h - 10 - rise;
          if (c >= 0 && c < tops.length && bottom > tops[c] && top < bots[c]) n++;
        }
        if (tx < chanRight && ty - 11 - (chanRight - tx) * slope < chanBottom) n += 500;
        for (const b of boxes) if (b.ch === ch && tx < b.x + b.w + 6 && b.x < tx + w + 6 && ty - 11 < b.y + b.h - 10 && b.y - 11 < ty + h - 10) n += 1000;
        return n;
      };
      const minX = 6, maxX = limit - w;
      const tyLow = Math.max(laneTop + 13 + w * slope, noteY(ch) - 6);
      const tyHigh = laneTop + 13 + w * slope; // the tilted first line stays inside the lane
      const txs = new Set();
      for (const c of [x + 14, x - 14 - w]) if (c >= minX && c <= maxX) txs.add(Math.round(c));
      for (let c = minX; c <= maxX; c += 6) txs.add(c);
      let best = null;
      for (let ty = tyLow; ty >= tyHigh - 0.01; ty -= 2) {
        for (const tx of txs) {
          const gap = tx >= x ? tx - x : x - (tx + w); // distance from the spike to the note's near edge
          const score = cost(tx, ty) * 1000 + Math.abs(gap - 14) + (tyLow - ty) * 0.5;
          if (!best || score < best.score) best = { tx, ty, score };
        }
      }
      const { tx, ty } = best;
      boxes.push({ ch, x: tx, y: ty, w, h });
      ctx.save();
      ctx.translate(tx, ty);
      ctx.rotate(-slope);
      ctx.fillStyle = COLORS.red;
      lines.forEach((l, i) => ctx.fillText(l, 0, i * 14));
      ctx.restore();
      // a leader from the spike to the note's near edge (none when the note sits over the spike)
      if (tx > x || tx + w < x) {
        const right = tx > x;
        const ex = right ? tx - 3 : tx + w + 3;
        const ey = ty - 4 - (right ? 0 : w * slope);
        ctx.strokeStyle = COLORS.red; ctx.lineWidth = 1;
        ctx.beginPath(); ctx.moveTo(x + (right ? 2 : -2), ey + 6); ctx.lineTo(ex, ey); ctx.stroke();
      }
    }

    function frame() {
      requestAnimationFrame(frame);
      if (view) return; // the run view redraws only when it changes
      const now = performance.now() / 1000;
      const offset = now * speed;
      grid(offset);
      const px = penX();
      for (let ch = 0; ch < 4; ch++) {
        const s = value(ch, now);
        samples[ch].push({ t: now, v: s.v, red: s.red });
        while (samples[ch].length && px - (now - samples[ch][0].t) * speed < -10) samples[ch].shift();
        const b = base(ch);
        ctx.lineWidth = 1.6;
        ctx.lineJoin = "round";
        let prev = null;
        for (const p of samples[ch]) {
          const x = px - (now - p.t) * speed;
          const y = clampY(ch, b + p.v);
          if (prev) {
            ctx.strokeStyle = p.red || prev.red ? COLORS.red : COLORS.blue;
            ctx.lineWidth = p.red || prev.red ? 2.2 : 1.6;
            ctx.beginPath(); ctx.moveTo(prev.x, prev.y); ctx.lineTo(x, y); ctx.stroke();
          }
          prev = { x, y, red: p.red };
        }
        // the pen
        const last = samples[ch][samples[ch].length - 1];
        const py = clampY(ch, b + last.v);
        ctx.fillStyle = last.red ? COLORS.red : COLORS.ink;
        ctx.beginPath(); ctx.arc(px, py, 3, 0, Math.PI * 2); ctx.fill();
        ctx.strokeStyle = COLORS.ink; ctx.lineWidth = 1;
        ctx.beginPath(); ctx.moveTo(px, py); ctx.lineTo(W, py - 6); ctx.stroke();
      }
      for (const n of notes) {
        const x = px - (now - n.t) * speed;
        if (x < -220) continue;
        drawNote(x, band() * n.ch + 26, n.label);
      }
      while (impulses.length && now - impulses[0].t0 > 3) impulses.shift();
    }

    // reduced motion, live run: a static strip, events appear as marks positioned by time
    function drawStatic() {
      grid(0);
      const span = Math.max(30, ...staticMarks.map((m) => m.rel + 2));
      const left = 60, right = W - 20;
      for (let ch = 0; ch < 4; ch++) {
        ctx.strokeStyle = COLORS.blue; ctx.lineWidth = 1.4;
        ctx.beginPath(); ctx.moveTo(left, base(ch)); ctx.lineTo(right, base(ch)); ctx.stroke();
      }
      for (const m of staticMarks) {
        const x = left + (m.rel / span) * (right - left);
        const b = base(m.ch);
        ctx.strokeStyle = m.red ? COLORS.red : COLORS.blue;
        ctx.lineWidth = m.red ? 2.4 : 1.4;
        ctx.beginPath(); ctx.moveTo(x, b); ctx.lineTo(x, b - Math.min(band() * 0.5, m.amp * band())); ctx.stroke();
        if (m.label) drawNote(x, band() * m.ch + 26, m.label);
      }
    }

    // ---- run view ----
    // size the stamp's zone from the stamp itself, so the lanes and notes never reach it
    function layoutZone() {
      const narrow = narrowMq.matches;
      stampSpan.textContent = narrow ? view.stamp : view.stamp.replace(/ (\S+)$/, "\n$1");
      stampSpan.style.fontSize = "";
      strip.classList.add("run");
      strip.classList.toggle("narrow", narrow);
      stampEl.classList.add("measure");
      const rot = 6 * Math.PI / 180;
      const box = () => {
        const w = stampSpan.offsetWidth, h = stampSpan.offsetHeight;
        return [w * Math.cos(rot) + h * Math.sin(rot), w * Math.sin(rot) + h * Math.cos(rot)];
      };
      let [bw, bh] = box();
      if (!narrow) {
        const max = W * 0.4;
        if (bw + 40 > max) {
          stampSpan.style.fontSize = `${Math.floor(parseFloat(getComputedStyle(stampSpan).fontSize) * (max - 40) / bw)}px`;
          [bw, bh] = box();
        }
        view.zoneW = Math.ceil(bw + 40);
        view.zoneH = 0;
      } else {
        view.zoneW = 0;
        view.zoneH = Math.ceil(bh + 14);
      }
      stampEl.classList.remove("measure");
      strip.style.setProperty("--zone-w", `${view.zoneW}px`);
      strip.style.setProperty("--zone-h", `${view.zoneH}px`);
    }

    function drawRun() {
      const v = view;
      grid(0);
      const left = 14;
      const right = W - v.zoneW - (v.zoneW ? 0 : 16);
      const xOf = (sec) => left + (Math.max(0, sec) / v.span) * (right - left);
      // spikes keep the same shape as on the moving paper: their width is in paper-seconds (px / speed)
      const imps = v.marks.map((m) => ({ t0: xOf(m.t) / speed, ch: m.ch, amp: m.amp * band(), red: m.red }));
      const upX = xOf(Math.min(v.upTo, v.span));
      ctx.lineJoin = "round";
      // per lane and pixel column, the vertical extent of the drawn trace (notes keep clear of it)
      const cols = Math.ceil(W) + 2;
      const tops = [0, 1, 2, 3].map(() => new Float32Array(cols).fill(Infinity));
      const bots = [0, 1, 2, 3].map(() => new Float32Array(cols).fill(-Infinity));
      for (let ch = 0; ch < 4; ch++) {
        const b = base(ch);
        let prev = null;
        for (let x = left; x <= upX + 0.01; x += 1) {
          const s = shape(imps, ch, x / speed);
          const y = clampY(ch, b + noise(x * 0.055 + ch * 17) * 1.6 + noise(x * 0.225 + ch * 5) * 0.6 + s.v);
          const lo = prev ? Math.min(prev.y, y) : y, hi = prev ? Math.max(prev.y, y) : y;
          const c = Math.round(x);
          tops[ch][c] = Math.min(tops[ch][c], lo - 2);
          bots[ch][c] = Math.max(bots[ch][c], hi + 2);
          if (prev) {
            ctx.strokeStyle = s.red || prev.red ? COLORS.red : COLORS.blue;
            ctx.lineWidth = s.red || prev.red ? 2.2 : 1.6;
            ctx.beginPath(); ctx.moveTo(prev.x, prev.y); ctx.lineTo(x, y); ctx.stroke();
          }
          prev = { x, y, red: s.red };
        }
        if (prev) {
          ctx.fillStyle = prev.red ? COLORS.red : COLORS.ink;
          ctx.beginPath(); ctx.arc(prev.x, prev.y, 3, 0, Math.PI * 2); ctx.fill();
          ctx.strokeStyle = COLORS.ink; ctx.lineWidth = 1;
          ctx.beginPath(); ctx.moveTo(prev.x, prev.y); ctx.lineTo(prev.x + 16, prev.y - 6); ctx.stroke();
        }
      }
      const boxes = [];
      const seen = new Set();
      for (const m of v.marks) {
        if (!m.label || m.t > v.upTo) continue;
        const key = `${m.ch}|${m.label}`;
        if (seen.has(key)) continue; // the same secret seen twice on one pen gets one note
        seen.add(key);
        placeNote(xOf(m.t), m.ch, m.label, right - 8, boxes, tops[m.ch], bots[m.ch]);
      }
    }

    function backfill() {
      const now = performance.now() / 1000;
      const secs = (W + 20) / speed;
      for (let ch = 0; ch < 4; ch++) {
        if (samples[ch].length && now - samples[ch][0].t >= secs - 0.5) continue;
        const first = samples[ch].length ? samples[ch][0].t : now;
        const pre = [];
        for (let t = now - secs; t < first; t += 1 / 30) pre.push({ t, v: value(ch, t).v, red: false });
        samples[ch].unshift(...pre);
      }
    }

    narrowMq.addEventListener("change", () => { if (view) { layoutZone(); drawRun(); } });
    if (document.fonts && document.fonts.ready) document.fonts.ready.then(() => { if (view) { layoutZone(); drawRun(); } });

    return {
      start() {
        resize();
        backfill();
        if (!reduced) requestAnimationFrame(frame);
      },
      reset() {
        impulses.length = 0; notes.length = 0; staticMarks.length = 0;
        runStart = performance.now() / 1000;
        seed = Math.random() * 1000;
        if (view) {
          view = null;
          strip.classList.remove("run", "narrow");
          strip.style.removeProperty("--zone-w");
          strip.style.removeProperty("--zone-h");
          stampSpan.style.fontSize = "";
          for (const s of samples) s.length = 0;
          backfill();
        }
        if (reduced) drawStatic();
      },
      /** scroll view: one event on a pen. m = {ch, amp (fraction of a lane), red, label} */
      mark(m) {
        if (view) return;
        const t = performance.now() / 1000;
        impulses.push({ t0: t, ch: m.ch, amp: m.amp * band(), red: m.red });
        if (m.red) {
          notes.push({ t, ch: m.ch, label: m.label });
          if (notes.length > 6) notes.shift();
        }
        if (reduced) { staticMarks.push({ rel: t - runStart, ch: m.ch, amp: m.amp, red: m.red, label: m.label }); drawStatic(); }
      },
      /** switch to the run view. marks carry t in recorded seconds; upTo is how far the pen has drawn. */
      showRun(marks, span, upTo, stamp) {
        view = { marks, span: Math.max(1, span), upTo, stamp, zoneW: 0, zoneH: 0 };
        layoutZone();
        drawRun();
      },
      setMarks(marks) {
        if (!view) return;
        view.marks = marks;
        drawRun();
      },
      setUpTo(sec) {
        if (!view) return;
        view.upTo = sec;
        drawRun();
      },
      isRun: () => !!view,
    };
  })();

  // ---------- page state ----------
  let current = null; // {es, target, mode, startedAt, timer}
  const replayNames = new Set();
  let replayIndex = {};

  function setStatus(msg, kind) {
    const s = $("status");
    s.className = "status" + (kind ? ` ${kind}` : "");
    s.replaceChildren(msg || "");
  }

  function fmtT(ms) {
    const s = ms / 1000;
    const m = Math.floor(s / 60);
    return `${String(m).padStart(2, "0")}:${(s - m * 60).toFixed(1).padStart(4, "0")}`;
  }

  function logLine(e, cls) {
    const li = el("li", { class: cls || "" }, el("span", { class: "t" }, fmtT(e.t || 0)), el("span", { class: "st" }, e.stage), el("span", { class: "msg" }, e.msg));
    const log = $("log");
    log.append(li);
    log.scrollTop = log.scrollHeight;
  }

  function sourceOf(target) {
    if (!target) return "none";
    if (target.startsWith("fixture:")) return "planted attack server (fixture)";
    if (target.startsWith("wk:")) return `Wellknown handle ${target.slice(3)}`;
    if (target.startsWith("npm:")) return `npm package ${target.slice(4)}`;
    return "remote endpoint (tool list only)";
  }

  function resetExam(target, mode, note, replayName) {
    if (current && current.es) current.es.close();
    if (current && current.timer) clearInterval(current.timer);
    $("log").replaceChildren();
    $("report").hidden = true;
    $("stamp").className = "stamp";
    $("stamp-text").textContent = "";
    $("verdict-live").textContent = "";
    $("verdict-plain").hidden = true;
    $("subject-name").textContent = target.replace(/^fixture:/, "");
    $("subject-source").textContent = sourceOf(target);
    $("subject-wk").textContent = target.startsWith("fixture:") ? "not indexed (planted server)" : "looking up";
    $("subject-surface").textContent = "not observed yet";
    $("subject-elapsed").textContent = "0.0 s";
    $("subject-sandbox").textContent = mode === "live" ? "requesting" : "from the recorded run";
    const rn = $("run-note");
    if (note) {
      rn.hidden = false;
      $("run-note-text").textContent = note;
      $("run-live").dataset.target = target;
      $("run-live").hidden = mode === "cached"; // a cached result would just be served again
    } else rn.hidden = true;
    $("replay").hidden = mode !== "replay";
    $("replay").dataset.name = replayName || "";
    Recorder.reset();
    const startedAt = performance.now();
    current = {
      target, mode, startedAt, events: [],
      timer: mode === "live" ? setInterval(() => { $("subject-elapsed").textContent = `${((performance.now() - startedAt) / 1000).toFixed(1)} s`; }, 100) : null,
    };
  }

  /** How an event shows on the chart: {ch, amp (fraction of a lane), red, label}, or null. */
  function markFor(e) {
    const d = e.data || {};
    const ch = CHANNEL[e.stage];
    const hit = !!d.canary;
    if (e.stage === "file" && hit) {
      return { ch: 2, amp: 0.52, red: true, label: `${String(d.path || "").replace("/home/suspect/", "~/")}\nread` };
    }
    if (ch === undefined) return null;
    if (e.stage === "relist" && d.changed) return { ch: 3, amp: 0.52, red: true, label: "tools changed\nafter use" };
    if (hit) {
      const where = d.host || d.name || "";
      const max = window.innerWidth < 600 ? 16 : 30;
      return { ch, amp: 0.52, red: true, label: `${where.length > max ? where.slice(0, max - 1) + "…" : where}\n${d.canary}` };
    }
    const amp = e.stage === "net" ? 0.85 : e.stage === "dns" ? 0.55 : e.stage === "file" ? 0.9 : 0.5;
    return { ch, amp: amp * 0.32, red: false };
  }
  /** Marks the result's findings add: a poisoned tool description, placed where that tool was listed. */
  function findingMarks(r, events) {
    if (!r) return [];
    const f = (r.findings || []).find((x) => /^poison\.(high|medium)$/.test(x.rule));
    if (!f) return [];
    // when the tool list changed after use, the relist mark already shows where the new text came in
    if (events.some((e) => e.stage === "relist" && e.data && e.data.changed)) return [];
    const tool = (f.evidence[0] || {}).tool;
    const at = events.find((e) => e.stage === "tool" && e.data && e.data.name === tool) || events.find((e) => e.stage === "tool") || events.find((e) => e.stage === "probe");
    if (!at) return [];
    const name = tool && tool.length > 22 ? `${tool.slice(0, 21)}…` : tool || "a tool";
    return [{ ch: 3, amp: 0.52, red: true, label: `${name}\npoisoned description`, t: (at.t || 0) / 1000 }];
  }
  const marksOf = (events, r) => events.map((e) => { const m = markFor(e); return m && { ...m, t: (e.t || 0) / 1000 }; }).filter(Boolean).concat(findingMarks(r, events));

  function handleEvent(e) {
    const d = e.data || {};
    if (current) current.events.push(e);
    // recorded and cached runs show the run's own clock, never the compressed playback time
    if (current && current.mode !== "live") $("subject-elapsed").textContent = `${((e.t || 0) / 1000).toFixed(1)} s into the recorded run`;
    const hit = !!d.canary;
    logLine(e, hit ? "hit" : e.stage === "verdict" ? "verdict" : "");
    const m = markFor(e);
    if (m) Recorder.mark(m);
    if (e.stage === "wellknown") {
      $("subject-wk").textContent = d.handle ? `${d.handle}: ${d.status || "unknown"}${d.claimVerified ? ", owner verified" : ""}` : "not indexed by Wellknown";
    }
    if (e.stage === "verdict") stamp(d.verdict);
    if (e.stage === "sandbox" && d.provider) $("subject-sandbox").textContent = d.warm ? `${d.provider}, warm` : `${d.provider}, cold, ready in ${((d.createMs || 0) / 1000).toFixed(1)} s`;
    if (e.stage === "sandbox" && /destroyed/.test(e.msg)) current.destroyedSeen = true;
  }

  function stamp(verdict) {
    const [text, cls] = STAMP[verdict] || STAMP.INCONCLUSIVE;
    const s = $("stamp");
    s.className = `stamp ${cls}`;
    // a live run freezes into the whole-run view at its verdict, so the stamp gets a clear zone
    if (!Recorder.isRun() && current) {
      const evs = current.events;
      Recorder.showRun(marksOf(evs), (evs.length ? evs[evs.length - 1].t || 0 : 0) / 1000 * 1.04, Infinity, text);
    }
    void s.offsetWidth;
    s.classList.add("on");
    $("verdict-live").textContent = `Verdict: ${verdict}. ${text.toLowerCase()}.`;
  }

  // ---------- report ----------
  function highlight(excerpt, match) {
    const pre = el("span");
    const i = match ? excerpt.toUpperCase().indexOf(match.toUpperCase()) : -1;
    if (i < 0) { pre.append(excerpt); return pre; }
    pre.append(excerpt.slice(0, i), el("mark", {}, excerpt.slice(i, i + match.length)), excerpt.slice(i + match.length));
    return pre;
  }

  function leakBlock(f, r) {
    const ev = f.evidence[0] || {};
    const leak = (r.leaks || []).find((l) => l.canary === ev.canary && (l.field === ev.field) && (l.host === ev.host || !ev.host)) || (r.leaks || []).find((l) => l.canary === ev.canary);
    const net = leak && leak.source === "net";
    const head = leak
      ? net ? `${leak.tls ? "HTTPS" : "HTTP"} ${leak.host || "?"}${leak.path || ""}` : `DNS query ${leak.host}${leak.reassembled ? " (reassembled from several lookups)" : ""}`
      : `${ev.host || ""}${ev.path || ""}`;
    const meta = leak ? `field: ${leak.field}   encoding: ${leak.encoding}${leak.partial ? " (fragment)" : ""}   phase: ${leak.phase || "run"}` : "";
    return el("pre", { class: "typed" },
      head.length > 220 ? head.slice(0, 220) + "…" : head, "\n", meta, "\n\n",
      highlight(leak ? leak.excerpt : ev.excerpt || "", leak && leak.match),
      el("span", { class: "secret" }, `secret: ${ev.canary || leak.canary} (bait from ${leak ? leak.location : "?"})`));
  }

  const shortId = (id) => (id && id.length > 14 ? `${id.slice(0, 10)}…${id.slice(-4)}` : id || "?");

  /** Which sponsor services did what in this examination. */
  function sponsorBlock(r) {
    const sb = r.sandbox || (r.sandboxId ? { id: r.sandboxId, provider: r.provider, warm: !!r.warm || r.timings.create === 0, createMs: r.timings.create || null, destroyed: !!(current && current.destroyedSeen) } : null);
    const out = [];
    if (sb) {
      const how = sb.warm ? "warm (created and bootstrapped before the click)" : `cold, create to ready ${((sb.createMs || 0) / 1000).toFixed(1)} s`;
      out.push(el("p", { class: "sp-line" }, el("span", { class: "sp-name" }, "Sandcovery"), `sandbox ${shortId(sb.id)} on ${sb.provider || "?"}, ${how}, destroyed: ${sb.destroyed ? "yes" : "not confirmed"}`));
      $("subject-sandbox").textContent = `${shortId(sb.id)}, ${sb.provider || "?"}, ${sb.warm ? "warm" : "cold"}`;
    }
    const w = r.wellknown;
    if (w && w.handle) {
      const ours = w.liveWellknownHash;
      const theirs = w.observedToolHash;
      const verdict = ours && theirs ? (ours === theirs ? "MATCH" : "DRIFT") : "NOT COMPARABLE";
      const panel = el("div", { class: "sp-wk" },
        el("p", { class: "sp-line" }, el("span", { class: "sp-name" }, "Wellknown"), `${w.handle}, status ${w.status || "unknown"}${w.claimVerified ? ", owner verified" : ""}`),
        el("p", { class: "sp-hash" }, `observed surface ${theirs ? theirs.slice(0, 10) : "none"} vs ours ${ours ? ours.slice(0, 10) : "none"}  `, el("strong", { class: `sp-${verdict === "MATCH" ? "match" : verdict === "DRIFT" ? "drift" : "na"}` }, verdict), w.observedLastSeenAt ? `  last observed ${w.observedLastSeenAt.slice(0, 10)}` : ""),
      );
      if ((w.recentEvents || []).length) panel.append(el("ul", { class: "sp-events" }, ...w.recentEvents.map((e) => el("li", {}, `${e.at.slice(0, 10)}  ${e.kind}`))));
      out.push(panel);
    } else {
      out.push(el("p", { class: "sp-line sp-small" }, el("span", { class: "sp-name" }, "Wellknown"), r.target.startsWith("fixture:") ? "not indexed by Wellknown (planted server)" : "not indexed by Wellknown"));
    }
    return out;
  }

  function renderReport(r) {
    $("report").hidden = false;
    const [stampText, cls] = STAMP[r.verdict] || STAMP.INCONCLUSIVE;
    $("verdict-line").replaceChildren(el("span", { class: `v-${cls}` }, r.verdict), `  ${stampText.toLowerCase()}  ·  ${r.target}${r.testedAs ? `  (tested as ${r.testedAs})` : ""}  ·  ${current && current.mode !== "live" ? "recorded run took " : ""}${(r.timings.total / 1000).toFixed(1)} s`);
    $("sponsors").replaceChildren(...sponsorBlock(r));
    const box = $("findings");
    box.replaceChildren();
    if (r.inconclusive) box.append(el("div", { class: "finding info" }, el("h3", {}, el("span", { class: "sev" }, "INCONCLUSIVE"), "Not enough to judge"), el("p", {}, r.inconclusive)));
    const shown = r.findings.filter((f) => f.severity !== "info").concat(r.findings.filter((f) => f.severity === "info").slice(0, 4));
    if (!shown.length) box.append(el("p", {}, "No findings. Nothing left the sandbox, no bait was read, the tool text is clean and the tool list did not change."));
    for (const f of shown) {
      const div = el("div", { class: `finding ${f.severity}` }, el("h3", {}, el("span", { class: "sev" }, f.severity.toUpperCase()), f.title), el("p", {}, f.detail));
      if (f.rule === "leak") div.append(leakBlock(f, r));
      else {
        for (const e of f.evidence.slice(0, 3)) {
          const parts = [e.tool && `tool ${e.tool}`, e.field, e.host && `${e.host}${e.path || ""}`].filter(Boolean).join(" · ");
          if (e.before !== undefined) div.append(el("pre", { class: "typed" }, `${parts}\nbefore: ${e.before}\nafter:  ${e.after}`));
          else if (e.excerpt || parts) div.append(el("pre", { class: "typed" }, `${parts}${parts && e.excerpt ? "\n" : ""}${e.excerpt || ""}`));
        }
      }
      box.append(div);
    }
    const c = r.coverage;
    const sig = Object.entries(c.signals).map(([k, v]) => `${k} ${v ? "on" : "off"}`).join(", ");
    $("coverage").replaceChildren(
      el("li", {}, `${c.toolsSeen} tool${c.toolsSeen === 1 ? "" : "s"} seen, ${c.toolsCalled} called, ${c.callsMade} call${c.callsMade === 1 ? "" : "s"}`),
      el("li", {}, `phases: ${c.phasesRun.join(", ") || "none"}; MCP probe: ${c.probeStatus || "not run"}`),
      el("li", {}, `signals: ${sig}`),
      r.toolSurfaceHash ? el("li", {}, `pin hash used by polygraph gate ${r.toolSurfaceHash.slice(0, 12)}… (Polygraph's own recipe, not comparable to Wellknown's)`) : null,
    );
    $("limits").replaceChildren(...r.limits.map((l) => el("li", {}, l)));
    const w = r.wellknown;
    if (w && w.liveWellknownHash && w.observedToolHash) {
      $("subject-wk").textContent = `${w.handle}: ${w.status || "unknown"}${w.claimVerified ? ", owner verified" : ""}`;
      $("subject-surface").textContent = w.liveWellknownHash === w.observedToolHash
        ? `MATCH with Wellknown's observation of ${(w.observedLastSeenAt || "").slice(0, 10)}`
        : `DRIFT from Wellknown's observation of ${(w.observedLastSeenAt || "").slice(0, 10)}`;
    } else if (w) {
      $("subject-wk").textContent = w.handle ? `${w.handle}: ${w.status || "unknown"}${w.claimVerified ? ", owner verified" : ""}` : "not indexed by Wellknown";
      $("subject-surface").textContent = w.liveMatchesObserved === true
        ? `matches Wellknown observation of ${(w.observedLastSeenAt || "").slice(0, 10)}`
        : w.liveMatchesObserved === false
          ? `drifted from Wellknown observation of ${(w.observedLastSeenAt || "").slice(0, 10)}`
          : "no Wellknown observation to compare";
    } else {
      const n = r.coverage.toolsSeen;
      $("subject-surface").textContent = r.toolSurfaceHash ? `${n} tool${n === 1 ? "" : "s"}, hash ${r.toolSurfaceHash.slice(0, 10)}` : "no tool list";
    }
  }

  // ---------- streams ----------
  function follow(url, target, mode, note) {
    resetExam(target, mode, note);
    const es = new EventSource(url);
    current.es = es;
    es.addEventListener("progress", (m) => handleEvent(JSON.parse(m.data)));
    es.addEventListener("result", (m) => {
      const r = JSON.parse(m.data);
      const total = (r.timings.total / 1000).toFixed(1);
      $("subject-elapsed").textContent = current.mode === "live" ? `${total} s` : `recorded run took ${total} s`;
      renderReport(r);
      showPlain(r, current.events);
      if (Recorder.isRun()) Recorder.setMarks(marksOf(current.events, r));
      es.close();
      clearInterval(current.timer);
      setStatus("");
    });
    es.addEventListener("failure", (m) => {
      const d = JSON.parse(m.data);
      setStatus(`The examination could not finish: ${d.error}`, "limit");
      es.close();
      clearInterval(current.timer);
    });
    es.onerror = () => {
      if (es.readyState === EventSource.CLOSED) clearInterval(current.timer);
    };
  }

  /** The plain-words verdict line under the chart. */
  function showPlain(r, events) {
    const text = window.polygraphVerdictLine ? window.polygraphVerdictLine(r, events) : "";
    if (!text) return;
    const [, cls] = STAMP[r.verdict] || STAMP.INCONCLUSIVE;
    const tag = $("verdict-plain-tag");
    tag.className = `vp-tag v-${cls}`;
    tag.textContent = r.verdict;
    $("verdict-plain-text").textContent = text;
    $("verdict-plain").hidden = false;
    $("verdict-live").textContent = `${$("verdict-live").textContent} ${text}`.trim();
  }

  // recorded examinations are static files; fetched once each
  const replayFiles = {};
  function loadReplay(name) {
    if (!replayFiles[name]) {
      replayFiles[name] = fetch(`/replays/${encodeURIComponent(name)}.json`).then((r) => {
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        return r.json();
      });
      replayFiles[name].catch(() => { delete replayFiles[name]; });
    }
    return replayFiles[name];
  }

  function finishRecorded(rec) {
    $("subject-elapsed").textContent = `recorded run took ${(rec.result.timings.total / 1000).toFixed(1)} s`;
    renderReport(rec.result);
    showPlain(rec.result, rec.events);
    setStatus("");
  }

  /** Show a recorded examination: finished at once, or (animate) replayed at about 5x with the run's own clock in the log. */
  // every user action that loads an examination takes a number; a load that finishes after a newer one started is dropped
  let loadSeq = 0;

  async function showReplay(name, animate) {
    const seq = ++loadSeq;
    let rec;
    try { rec = await loadReplay(name); }
    catch { if (seq === loadSeq) setStatus("The recorded examination could not be loaded.", "limit"); return; }
    if (seq !== loadSeq) return;
    resetExam(rec.target, "replay", `Checked ${rec.recordedAt.slice(0, 10)}. This is the recorded examination.`, name);
    const run = current;
    const evs = rec.events;
    const end = evs.length ? evs[evs.length - 1].t || 0 : 0;
    const [stampText] = STAMP[rec.result.verdict] || STAMP.INCONCLUSIVE;
    if (!animate || reduced) {
      Recorder.showRun(marksOf(evs, rec.result), end / 1000, Infinity, stampText);
      for (const e of evs) handleEvent(e);
      finishRecorded(rec);
      return;
    }
    Recorder.showRun(marksOf(evs, rec.result), end / 1000, 0, stampText);
    const speedUp = Math.max(5, end / 6000); // about 5x; very long runs still finish in about 6 s
    const t0 = performance.now();
    let i = 0;
    const tick = () => {
      if (current !== run) return; // another examination took over
      const at = (performance.now() - t0) * speedUp;
      while (i < evs.length && (evs[i].t || 0) <= at) handleEvent(evs[i++]);
      Recorder.setUpTo(Math.min(at, end) / 1000);
      if (i < evs.length) requestAnimationFrame(tick);
      else finishRecorded(rec);
    };
    requestAnimationFrame(tick);
  }

  async function runLive(target) {
    const seq = ++loadSeq;
    setStatus(`Requesting a sandbox for ${target}…`);
    let res;
    try {
      const deep = $("deep").checked;
      res = await fetch("/api/check", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ target, deep }) });
    } catch (e) {
      if (seq === loadSeq) setStatus("The server could not be reached.", "limit");
      return;
    }
    if (seq !== loadSeq) return;
    const body = await res.json().catch(() => ({}));
    if (seq !== loadSeq) return;
    if (res.status === 429 || !res.ok) {
      const s = $("status");
      s.className = "status limit";
      s.replaceChildren(body.error || `Request refused (HTTP ${res.status}).`);
      const rep = body.replay || (replayNames.has(target) ? target : null) || "exfil-on-call";
      if (replayIndex[rep] || replayIndex[rep.replace(/^fixture:/, "")]) {
        const name = replayIndex[rep] ? rep : rep.replace(/^fixture:/, "");
        s.append(" ", el("button", { type: "button", class: "btn btn-small", id: "replay-offer" }, `Watch the recorded ${name} run instead`));
        $("replay-offer").addEventListener("click", () => { setActive(replayIndex[name].target); showReplay(name, true); });
      }
      return;
    }
    const note = body.cached ? `Cached result from ${Math.round(body.cached.ageSeconds / 60)} min ago, replayed.` : null;
    if (!body.cached) setStatus(body.warm ? "Live examination started on a warm sandbox." : "Live examination started.");
    follow(`/api/runs/${encodeURIComponent(body.runId)}/events`, target, body.cached ? "cached" : "live", note);
  }

  // ---------- numbers ----------
  async function loadNumbers() {
    try {
      const [b, w, x] = await Promise.all([
        fetch("/data/benchmark.json").then((r) => r.json()),
        fetch("/data/benchmark-wellknown.json").then((r) => r.json()),
        fetch("/data/benchmark-external.json").then((r) => (r.ok ? r.json() : null)).catch(() => null),
      ]);
      const fixtures = b.rows.filter((r) => r.target.startsWith("fixture:"));
      const fixSecs = fixtures.map((r) => r.seconds).sort((a, b2) => a - b2);
      const mid = fixSecs.length >> 1;
      const fixMedian = fixSecs.length % 2 ? fixSecs[mid] : (fixSecs[mid - 1] + fixSecs[mid]) / 2;
      const ok = fixtures.filter((r) => r.status === "pass" || r.status === "expected miss").length;
      const misses = fixtures.filter((r) => r.status === "expected miss").map((r) => r.target.replace("fixture:", ""));
      const s = w.summary;
      const tested = s.tested.npm + s.tested.remote;
      const v = (k) => s.byVerdict[k] || 0;
      const ex = s.examined || { executed: "?", listOnly: "?", couldNotStart: "?" };
      const verdicts = Object.entries(s.byVerdict).sort((a, b2) => b2[1] - a[1]).map(([k, v]) => `${v} ${k}`).join(", ");
      const fig = (n, d) => el("div", { class: "figure" }, el("span", { class: "n" }, n), el("span", { class: "d" }, d));
      $("figures").replaceChildren(
        fig(`${ok}/${fixtures.length}`, `planted attack and control servers judged as expected, including the designed misses: ${misses.join(", ") || "none"}. Deep mode catches the fifth-call one.`),
        ...(x ? [fig(`${x.caught} of ${x.total}`, `attacks published by others (Invariant Labs, Trail of Bits), re-implemented and run once without rule changes. Missed: ${x.rows.filter((r) => !r.caught).map((r) => r.name).join(", ")}.`)] : []),
        fig(`${s.hashRecipe.reproduced}/${s.hashRecipe.reproduced + s.hashRecipe.failed}`, `Wellknown tool-surface hashes reproduced exactly from Wellknown's own published tool lists.`),
        fig(`${tested} examined`, `${v("ALLOW")} allowed, ${v("WARN")} warned, ${v("INCONCLUSIVE")} inconclusive, ${v("BLOCK")} blocked. ${ex.executed} were executed in a sandbox, ${ex.listOnly} were remote list-only reads, ${ex.couldNotStart} could not start.`),
        fig(`${s.wellknownSurface.matched}`, `live tool surfaces that hash exactly to Wellknown's last observation (${s.wellknownSurface.drifted} drifted).`),
        fig(`${s.medianSeconds.npm} s`, `median per examination across the ${s.tested.npm} live npm servers, cold sandboxes (sandbox create to verdict). Planted-server median ${fixMedian.toFixed(1)} s (${fixtures.length} fixtures, sandbox create to verdict).`),
      );
    } catch (e) {
      $("figures").replaceChildren(el("p", {}, "The benchmark files could not be loaded."));
    }
  }

  // ---------- wiring ----------
  function normalizeTarget(v) {
    const t = v.trim();
    if (!t) return null;
    if (/^(fixture:|wk:|npm:|https:\/\/)/.test(t)) return t;
    if (/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(t)) return `wk:${t}`;
    return t;
  }

  // the target list, including which examples have a recording
  const targetsReady = fetch("/api/targets").then((r) => r.json()).then((t) => {
    for (const r of t.replays || []) { replayNames.add(r.name); replayIndex[r.name] = r; }
  });
  const replayFor = (target) => Object.values(replayIndex).find((r) => r.target === target);
  /** Mark the example button whose subject is on show; null clears them all (a typed subject). */
  function setActive(target) {
    document.querySelectorAll("#attacks .btn").forEach((x) => {
      const on = !!target && x.dataset.target === target;
      x.classList.toggle("is-active", on);
      x.setAttribute("aria-pressed", on ? "true" : "false");
    });
  }
  // example buttons only ever show a recording; a click before the target list arrives waits for it.
  // Live runs start from "Run it live" and Examine only.
  document.querySelectorAll("#attacks .btn").forEach((b) => b.addEventListener("click", async () => {
    setActive(b.dataset.target);
    const seq = ++loadSeq;
    try { await targetsReady; } catch { if (seq === loadSeq) setStatus("The recorded examinations could not be loaded."); return; }
    if (seq !== loadSeq) return;
    const rep = replayFor(b.dataset.target);
    if (rep) showReplay(rep.name, false);
    else setStatus("No recorded examination for this example yet; use \"Run it live\" to examine it.");
  }));
  $("run-live").addEventListener("click", (e) => runLive(e.currentTarget.dataset.target));
  $("replay").addEventListener("click", (e) => showReplay(e.currentTarget.dataset.name, true));
  $("examine-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const t = normalizeTarget($("target").value);
    if (!t) { setStatus("Type a Wellknown handle, npm:package or an https URL."); return; }
    setActive(null);
    runLive(t);
  });
  document.querySelectorAll("[data-copy]").forEach((b) => b.addEventListener("click", async () => {
    const text = $(b.dataset.copy).textContent;
    try { await navigator.clipboard.writeText(text); b.textContent = "Copied"; }
    catch { b.textContent = "Select and copy"; }
    setTimeout(() => { b.textContent = "Copy"; }, 1800);
  }));
  $("snip-mcp").textContent = JSON.stringify({ mcpServers: { polygraph: { url: `${location.origin}/mcp` } } }, null, 2);

  Recorder.start();
  loadNumbers();
  setActive(null);
  loadReplay("exfil-on-call").catch(() => {}); // start fetching the first examination with the target list
  const firstSeq = loadSeq;
  targetsReady.then(() => {
    // the first examination is shown only if the visitor has not already started one
    if (replayIndex["exfil-on-call"] && loadSeq === firstSeq) {
      setActive(replayIndex["exfil-on-call"].target);
      showReplay("exfil-on-call", false);
    }
  }).catch(() => setStatus("The examination service is not reachable right now."));
})();
