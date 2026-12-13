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
  const Recorder = (function () {
    const canvas = $("chart");
    const ctx = canvas.getContext("2d");
    let W = 0, H = 0, dpr = 1, speed = 40;
    const samples = [[], [], [], []]; // {t, v, red}
    const impulses = []; // {t0, ch, amp, red}
    const notes = []; // {t, ch, label}
    const staticMarks = []; // reduced motion: {rel, ch, amp, red, label}
    let runStart = performance.now() / 1000;
    let seed = Math.random() * 1000;

    function resize() {
      const r = canvas.getBoundingClientRect();
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      W = Math.max(200, r.width);
      H = Math.max(120, r.height);
      canvas.width = Math.round(W * dpr);
      canvas.height = Math.round(H * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      speed = W < 600 ? 26 : 40;
      if (reduced) drawStatic();
    }
    new ResizeObserver(resize).observe(canvas);

    const band = () => H / 4;
    const base = (ch) => band() * ch + band() * 0.58;
    const penX = () => W - 30;

    // smooth value noise for the idle tremor
    function noise(x) {
      const i = Math.floor(x), f = x - i;
      const h = (n) => { const s = Math.sin(n * 127.1 + seed) * 43758.5453; return s - Math.floor(s); };
      const u = f * f * (3 - 2 * f);
      return (h(i) * (1 - u) + h(i + 1) * u) * 2 - 1;
    }

    function value(ch, t) {
      let v = noise(t * 2.2 + ch * 17) * 1.6 + noise(t * 9 + ch * 5) * 0.6;
      let red = false;
      for (const im of impulses) {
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
      // channel separators
      ctx.strokeStyle = COLORS.ink; ctx.globalAlpha = 0.35;
      for (let c = 1; c < 4; c++) { ctx.beginPath(); ctx.moveTo(0, band() * c + 0.5); ctx.lineTo(W, band() * c + 0.5); ctx.stroke(); }
      ctx.globalAlpha = 1;
    }

    function drawNote(x, y, label) {
      ctx.font = `italic ${W < 600 ? 11 : 12}px 'Plex Mono', ui-monospace, monospace`;
      const lines = label.split("\n");
      const w = Math.max(...lines.map((l) => ctx.measureText(l).width));
      // write on whichever side has room; the channel labels occupy the left 110 px
      const rightRoom = W - 36 - (x + 10);
      const leftRoom = x - 10 - 110;
      const flip = rightRoom < w && leftRoom > rightRoom;
      const tx = flip ? Math.max(110, x - 10 - w) : x + 10;
      ctx.save();
      ctx.translate(tx, Math.max(14, y - 6));
      ctx.rotate(-0.05);
      ctx.fillStyle = COLORS.red;
      lines.forEach((l, i) => ctx.fillText(l, 0, i * 14));
      ctx.restore();
      ctx.strokeStyle = COLORS.red; ctx.lineWidth = 1;
      ctx.beginPath(); ctx.moveTo(x + (flip ? -1 : 1), y); ctx.lineTo(x + (flip ? -8 : 8), Math.max(8, y - 10)); ctx.stroke();
    }

    function frame() {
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
          const y = Math.max(band() * ch + 3, Math.min(band() * (ch + 1) - 3, b + p.v));
          if (prev) {
            ctx.strokeStyle = p.red || prev.red ? COLORS.red : COLORS.blue;
            ctx.lineWidth = p.red || prev.red ? 2.2 : 1.6;
            ctx.beginPath(); ctx.moveTo(prev.x, prev.y); ctx.lineTo(x, y); ctx.stroke();
          }
          prev = { x, y, red: p.red };
        }
        // the pen
        const last = samples[ch][samples[ch].length - 1];
        const py = Math.max(band() * ch + 3, Math.min(band() * (ch + 1) - 3, b + last.v));
        ctx.fillStyle = last.red ? COLORS.red : COLORS.ink;
        ctx.beginPath(); ctx.arc(px, py, 3, 0, Math.PI * 2); ctx.fill();
        ctx.strokeStyle = COLORS.ink; ctx.lineWidth = 1;
        ctx.beginPath(); ctx.moveTo(px, py); ctx.lineTo(W, py - 6); ctx.stroke();
      }
      for (const n of notes) {
        const x = px - (now - n.t) * speed;
        if (x < -220) continue;
        const y = band() * n.ch + 10;
        drawNote(x, y + 16, n.label);
      }
      while (impulses.length && now - impulses[0].t0 > 3) impulses.shift();
      requestAnimationFrame(frame);
    }

    // reduced motion: a static strip, events appear as marks positioned by time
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
        ctx.beginPath(); ctx.moveTo(x, b); ctx.lineTo(x, b - Math.min(band() * 0.5, m.amp)); ctx.stroke();
        if (m.label) drawNote(x, band() * m.ch + 26, m.label);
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
        if (reduced) drawStatic();
      },
      pulse(ch, amp) {
        const t = performance.now() / 1000;
        impulses.push({ t0: t, ch, amp: amp * band() * 0.32, red: false });
        if (reduced) { staticMarks.push({ rel: t - runStart, ch, amp: amp * band() * 0.32 }); drawStatic(); }
      },
      spike(ch, label) {
        const t = performance.now() / 1000;
        impulses.push({ t0: t, ch, amp: band() * 0.52, red: true });
        notes.push({ t, ch, label });
        if (notes.length > 6) notes.shift();
        if (reduced) { staticMarks.push({ rel: t - runStart, ch, amp: band() * 0.5, red: true, label }); drawStatic(); }
      },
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

  function resetExam(target, mode, note) {
    if (current && current.es) current.es.close();
    if (current && current.timer) clearInterval(current.timer);
    $("log").replaceChildren();
    $("report").hidden = true;
    $("stamp").className = "stamp";
    $("stamp-text").textContent = "";
    $("verdict-live").textContent = "";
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
    Recorder.reset();
    const startedAt = performance.now();
    current = {
      target, mode, startedAt,
      timer: mode === "live" ? setInterval(() => { $("subject-elapsed").textContent = `${((performance.now() - startedAt) / 1000).toFixed(1)} s`; }, 100) : null,
    };
  }

  function handleEvent(e) {
    const d = e.data || {};
    // recorded and cached runs show the run's own clock, never the compressed playback time
    if (current && current.mode !== "live") $("subject-elapsed").textContent = `${((e.t || 0) / 1000).toFixed(1)} s into the recorded run`;
    const hit = !!d.canary;
    logLine(e, hit ? "hit" : e.stage === "verdict" ? "verdict" : "");
    const ch = CHANNEL[e.stage];
    if (e.stage === "file" && hit) {
      Recorder.spike(2, `${String(d.path || "").replace("/home/suspect/", "~/")}\nread`);
    } else if (hit && ch !== undefined) {
      const where = d.host || d.name || "";
      const max = window.innerWidth < 600 ? 22 : 30;
      Recorder.spike(ch, `${where.length > max ? where.slice(0, max - 1) + "…" : where}\n${d.canary}`);
    } else if (ch !== undefined) {
      const amp = e.stage === "net" ? 0.85 : e.stage === "dns" ? 0.55 : e.stage === "file" ? 0.9 : e.stage === "relist" && d.changed ? 1.1 : 0.5;
      Recorder.pulse(ch, amp);
    }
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
    $("stamp-text").textContent = text;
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

  function playReplay(name) {
    const r = replayIndex[name];
    if (!r) return;
    follow(`/api/replays/${encodeURIComponent(name)}/events`, r.target, "replay", `Checked ${r.recordedAt.slice(0, 10)}. This is the recorded examination.`);
  }

  async function runLive(target) {
    setStatus(`Requesting a sandbox for ${target}…`);
    let res;
    try {
      const deep = $("deep").checked;
      res = await fetch("/api/check", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ target, deep }) });
    } catch (e) {
      setStatus("The server could not be reached.", "limit");
      return;
    }
    const body = await res.json().catch(() => ({}));
    if (res.status === 429 || !res.ok) {
      const s = $("status");
      s.className = "status limit";
      s.replaceChildren(body.error || `Request refused (HTTP ${res.status}).`);
      const rep = body.replay || (replayNames.has(target) ? target : null) || "exfil-on-call";
      if (replayIndex[rep] || replayIndex[rep.replace(/^fixture:/, "")]) {
        const name = replayIndex[rep] ? rep : rep.replace(/^fixture:/, "");
        s.append(" ", el("button", { type: "button", class: "btn btn-small", id: "replay-offer" }, `Watch the recorded ${name} run instead`));
        $("replay-offer").addEventListener("click", () => playReplay(name));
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

  // example buttons: show the recorded examination at once; a live run stays one click away
  const replayFor = (target) => Object.values(replayIndex).find((r) => r.target === target);
  document.querySelectorAll("#attacks .btn").forEach((b) => b.addEventListener("click", () => {
    const rep = replayFor(b.dataset.target);
    if (rep) playReplay(rep.name);
    else runLive(b.dataset.target);
  }));
  $("run-live").addEventListener("click", (e) => runLive(e.currentTarget.dataset.target));
  $("examine-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const t = normalizeTarget($("target").value);
    if (!t) { setStatus("Type a Wellknown handle, npm:package or an https URL."); return; }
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
  fetch("/api/targets").then((r) => r.json()).then((t) => {
    for (const r of t.replays || []) { replayNames.add(r.name); replayIndex[r.name] = r; }
    if (replayIndex["exfil-on-call"]) playReplay("exfil-on-call");
  }).catch(() => setStatus("The examination service is not reachable right now."));
})();
