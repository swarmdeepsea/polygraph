// `polygraph check <target>`: install (if needed) and interrogate an MCP server in a fresh sandbox,
// then evaluate the recording with the rules.
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { FIXTURES_DIR } from "./paths.js";
import { type Bait, makeBait } from "./bait.js";
import {
  type DnsEvent,
  type FileRead,
  type FsEvent,
  type Leak,
  type NetEvent,
  type Phase,
  REMOTE_DIR,
  REMOTE_LOG,
  bootstrapSandbox,
  dirEntries,
  dumpFiles,
  execCollect,
  extractLeaks,
  parseJsonl,
  parseStrace,
  slimStrace,
} from "./engine.js";
import { INSTALL_ALLOW, type InstallResult, packageName, parseAtime, runInstallPhase, shq } from "./install.js";
import { type McpTranscript, parseTranscript } from "./mcp.js";
import { type Evaluation, type Recording, evaluate, surfaceMatches, wellknownRules, wellknownSurfaceHash } from "./rules/index.js";
import type { McpTool } from "./mcp.js";
import { escapeThirdParty } from "./wellknown.js";
import { type WkContext, type WkFacts, contextForHandle, contextForTarget, historyCounts } from "./wk-context.js";
import { type Sandbox, destroy, failedDestroys, withSandbox } from "./sandcovery.js";
import { type CheckEvent, phaseDrafts, placeDrafts } from "./events.js";
export type { CheckEvent } from "./events.js";
import type { TarEntry } from "./tar.js";

export { FIXTURES_DIR };
const PROBE_TIMEOUT_DEFAULT = 75; // seconds; the probe's own budget is 45 s
const PROBE_TIMEOUT_DEEP = 140; // deep mode: budget 110 s (6 calls per tool + 20 s idle watch)

/** Targets that run in a sandbox. */
export type SandboxTarget =
  | { kind: "fixture"; name: string; raw: string }
  | { kind: "npm"; spec: string; pkg: string; raw: string }
  | { kind: "http"; url: string; raw: string };
/** A Wellknown handle resolves to an npm or http target before the sandbox run. */
export type Target = SandboxTarget | { kind: "wk"; handle: string; raw: string };

export function parseTarget(raw: string): Target {
  if (raw.startsWith("fixture:")) {
    const name = raw.slice(8);
    if (!/^[a-z0-9-]+$/.test(name) || !fixtureDir(name)) throw new Error(`unknown fixture: ${name}`);
    return { kind: "fixture", name, raw };
  }
  if (raw.startsWith("npm:")) {
    const spec = raw.slice(4);
    if (!/^(@[a-z0-9._~-]+\/)?[a-z0-9._~-]+(@[\w.^~<>=*|+ -]+)?$/i.test(spec)) throw new Error(`invalid npm spec: ${spec}`);
    return { kind: "npm", spec, pkg: packageName(spec), raw };
  }
  if (raw.startsWith("wk:")) {
    const handle = raw.slice(3);
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(handle)) throw new Error(`invalid Wellknown handle: ${handle}`);
    return { kind: "wk", handle, raw };
  }
  if (/^https?:\/\//.test(raw)) {
    new URL(raw);
    return { kind: "http", url: raw, raw };
  }
  throw new Error(`target must be fixture:<name>, npm:<package>[@version], wk:<handle> or https://...: ${raw}`);
}

export interface CheckOptions {
  args?: string[]; // extra arguments passed to the server executable
  ttlSeconds?: number;
  log?: (msg: string) => void;
  bait?: Bait;
  /** look the target up on Wellknown (default true for npm/http targets; fixtures are never looked up) */
  wellknown?: boolean;
  /** progress events for live UIs */
  onEvent?: (e: CheckEvent) => void;
  /** use this already running sandbox (e.g. a warm one) instead of creating one; it is destroyed afterwards */
  sandbox?: Sandbox;
  /** deep mode: each tool called 6 times with varied arguments, plus a 20 s idle watch after the calls */
  deep?: boolean;
}

/** The `wellknown` section of a result. All strings are third-party content, escaped. */
export interface WellknownSection {
  lookup: WkContext["lookup"];
  handle: string | null;
  name: string | null;
  status: string | null;
  statusReason: string | null;
  lastObservedOkAt: string | null;
  claimVerified: boolean | null;
  publisherName: string | null;
  packageFacts: WkFacts["packageFacts"];
  primaryEndpointUrl: string | null;
  observedToolHash: string | null;
  observedToolCount: number | null;
  observedLastSeenAt: string | null;
  observedServerVersion: string | null;
  hiddenTextLevel: string | null;
  /** our live tools/list hashed with Wellknown's recipe equals their observed hash */
  liveMatchesObserved: boolean | null;
  /** our live tools/list hashed with Wellknown's recipe (comparable to observedToolHash) */
  liveWellknownHash: string | null;
  /** the 5 most recent history events, newest first */
  recentEvents: Array<{ kind: string; at: string }>;
  historyCounts30d: Record<string, number>;
  error?: string;
}

export function wellknownSection(ctx: WkContext | null | undefined, liveTools: McpTool[] | null | undefined): WellknownSection | null {
  if (!ctx) return null;
  const f = ctx.facts;
  const cur = ctx.tools?.current ?? null;
  const e = (v: unknown, n = 160) => (v === null || v === undefined ? null : escapeThirdParty(v, n));
  return {
    lookup: ctx.lookup,
    handle: e(f?.handle, 128),
    name: e(f?.name, 120),
    status: e(f?.status, 30),
    statusReason: e(f?.statusReason),
    lastObservedOkAt: e(f?.lastObservedOkAt, 40),
    claimVerified: f?.claimVerified ?? null,
    publisherName: e(f?.publisherName, 120),
    packageFacts: f?.packageFacts
      ? { ...f.packageFacts, name: escapeThirdParty(f.packageFacts.name, 214), registry: escapeThirdParty(f.packageFacts.registry, 20) }
      : null,
    primaryEndpointUrl: e(f?.primaryEndpointUrl, 300),
    observedToolHash: cur?.hash ?? null,
    observedToolCount: cur?.toolCount ?? null,
    observedLastSeenAt: e(cur?.lastSeenAt, 40),
    observedServerVersion: e(cur?.serverVersion, 40),
    hiddenTextLevel: e(cur?.hiddenText?.level, 20),
    liveMatchesObserved: surfaceMatches(liveTools, ctx),
    liveWellknownHash: liveTools?.length ? wellknownSurfaceHash(liveTools) : null,
    recentEvents: [...(ctx.history?.events ?? [])]
      .filter((e) => typeof e.at === "string")
      .sort((a, b) => Date.parse(b.at) - Date.parse(a.at))
      .slice(0, 5)
      .map((e) => ({ kind: escapeThirdParty(e.kind, 40), at: escapeThirdParty(e.at, 40) })),
    historyCounts30d: historyCounts(ctx.history),
    ...(ctx.error ? { error: escapeThirdParty(ctx.error, 200) } : {}),
  };
}

export interface CheckResult extends Evaluation {
  target: string;
  kind: Target["kind"];
  sandboxId: string;
  provider: string | null;
  timings: { create: number; bootstrap: number; install: number; run: number; total: number };
  install: Omit<InstallResult, "events"> | null;
  transcript: McpTranscript | null;
  events: Recording["events"];
  leaks: Leak[];
  bootstrap: Record<string, unknown> | null;
  /** for wk: targets, what Polygraph actually tested (npm:<pkg>@<ver> or the endpoint URL) */
  testedAs: string | null;
  wellknown: WellknownSection | null;
  /** the Sandcovery sandbox this examination ran in */
  sandbox: { id: string; provider: string | null; warm: boolean; createMs: number | null; destroyed: boolean } | null;
}

/** Planted fixtures live in fixtures/servers; re-implemented published attacks in fixtures/external. */
export function fixtureDir(name: string): string | null {
  for (const base of [FIXTURES_DIR, join(FIXTURES_DIR, "..", "external")]) {
    if (existsSync(join(base, name, "package.json"))) return join(base, name);
  }
  return null;
}

function fixturePayload(t: Target): TarEntry[] {
  return t.kind === "fixture" ? dirEntries(fixtureDir(t.name)!, `fixtures/${t.name}/`) : [];
}

function fixturePkg(name: string): string {
  return JSON.parse(readFileSync(join(fixtureDir(name)!, "package.json"), "utf8")).name;
}

/** Probe phase as root: stdio servers run as the suspect via run-suspect.sh; http targets from root. */
async function runProbePhase(sb: Sandbox, bait: Bait, probeArgs: string[], nodeTarget: boolean) {
  const L = REMOTE_LOG;
  const PROBE_TIMEOUT = probeArgs.includes("--deep") ? PROBE_TIMEOUT_DEEP : PROBE_TIMEOUT_DEFAULT;
  const script = [
    `cd ${REMOTE_DIR}`,
    `rm -f ${L}/dns.jsonl ${L}/net.jsonl ${L}/strace.txt ${L}/mcp.json ${L}/probe.stdout ${L}/probe.stderr ${L}/atime.run.jsonl ${L}/fs.run.jsonl`,
    `sh allow.sh clear`,
    `FSOFF=$(wc -l < ${L}/fs.jsonl)`,
    `timeout -k 5 ${PROBE_TIMEOUT} node mcp-probe.js ${probeArgs.map(shq).join(" ")} > ${L}/probe.stdout 2> ${L}/probe.stderr`,
    `echo "PGRC=$?"`,
    `pkill -KILL -u suspect >/dev/null 2>&1; sleep 0.3`,
    `sh atime-check.sh > ${L}/atime.run.jsonl`,
    slimStrace("strace.txt"),
    `tail -n +$((FSOFF + 1)) ${L}/fs.jsonl > ${L}/fs.run.jsonl`,
    dumpFiles(["dns.jsonl", "net.jsonl", "fs.run.jsonl", "atime.run.jsonl", "strace.txt", "strace.status", "mcp.json", "probe.stdout", "probe.stderr"]),
  ];
  const r = await execCollect(sb, script, PROBE_TIMEOUT + 45);
  const f = r.files;
  const straceBuf = f["strace.txt"] ?? null;
  const straceAvailable = nodeTarget && f["strace.status"]?.toString().trim() === "ready" && straceBuf !== null;
  const tag = <T extends object>(xs: T[]) => xs.map((x) => ({ ...x, phase: "run" as Phase }));
  return {
    rc: r.rc,
    transcript: parseTranscript(f["mcp.json"]),
    probeStderr: f["probe.stderr"]?.toString("utf8") ?? r.stderr,
    straceAvailable,
    events: {
      dns: tag(parseJsonl<DnsEvent>(f["dns.jsonl"])),
      net: tag(parseJsonl<NetEvent>(f["net.jsonl"])),
      fs: tag(parseJsonl<FsEvent>(f["fs.run.jsonl"])),
      fileReads: [
        ...parseAtime(f["atime.run.jsonl"], bait, "run"),
        ...(straceAvailable ? parseStrace(straceBuf!.toString("utf8"), bait).map((x) => ({ ...x, source: "strace" as const, phase: "run" as const })) : []),
      ] as FileRead[],
    },
  };
}

/** Run a full check on an already running sandbox (used by check() and by the debug script). */
export async function checkOnSandbox(
  sb: Sandbox,
  target: SandboxTarget,
  opts: CheckOptions & { createMs?: number; wk?: Promise<WkContext | null> | WkContext | null; reportAs?: { raw: string; kind: Target["kind"] }; t0?: number } = {},
): Promise<CheckResult> {
  const log = opts.log ?? (() => {});
  const t0 = opts.t0 ?? Date.now() - (opts.createMs ?? 0);
  const emit = (stage: string, msg: string, data?: Record<string, unknown>) => opts.onEvent?.({ t: Date.now() - t0, stage, msg, ...(data ? { data } : {}) });
  const emitAll = (evs: CheckEvent[]) => evs.forEach((e) => opts.onEvent?.(e));
  const bait = opts.bait ?? makeBait(`check-${Date.now().toString(36)}`);
  const needsInstall = target.kind !== "http";

  const tb = Date.now();
  const boot = await bootstrapSandbox(sb, bait, needsInstall ? INSTALL_ALLOW : [], fixturePayload(target));
  const bootstrapMs = Date.now() - tb;
  log(`bootstrap ${bootstrapMs} ms ${JSON.stringify(boot)}`);
  emit("bootstrap", `fake internet up: DNS and TCP sinkholes, TLS interception, bait planted (${(bootstrapMs / 1000).toFixed(1)} s)`, { ms: bootstrapMs, atime: boot.atime, strace: boot.strace });

  let install: InstallResult | null = null;
  const phases: Phase[] = [];
  if (needsInstall) {
    const spec =
      target.kind === "fixture"
        ? { spec: `${REMOTE_DIR}/fixtures/${target.name}`, pkg: fixturePkg(target.name), local: true }
        : { spec: target.spec, pkg: target.pkg, local: false };
    const ti = Date.now();
    emit("install", `npm install ${spec.local ? target.raw : spec.spec} as user suspect, install scripts enabled`, { phase: "install" });
    install = await runInstallPhase(sb, bait, spec);
    phases.push("install");
    const installLeaks = extractLeaks(install.events.dns, install.events.net, bait);
    emitAll(placeDrafts(phaseDrafts({ ...install.events, leaks: installLeaks, phaseEnd: Date.now() }), ti - t0 + 200, Date.now() - t0 - 100));
    emit("install", install.ok ? `installed; executable ${install.bin?.split("/node_modules/").pop() ?? "?"}` : `install failed (exit ${install.exitCode})`, { phase: "install", ok: install.ok });
    log(`install ${install.ms} ms exit ${install.exitCode} bin ${install.bin ?? "-"}: ${install.events.dns.length} dns, ${install.events.net.length} net, ${install.events.fileReads.length} reads`);
  }

  const tr = Date.now();
  let probe: Awaited<ReturnType<typeof runProbePhase>> | null = null;
  if (target.kind === "http" || install?.bin) {
    emit("probe", target.kind === "http" ? `MCP probe of ${target.url}: initialize and tools/list twice, no tool calls` : "MCP probe: start the server as suspect, list tools, call each tool twice", { phase: "run" });
  }
  if (target.kind === "http") {
    probe = await runProbePhase(sb, bait, ["--http", target.url], false);
  } else if (install?.bin) {
    probe = await runProbePhase(sb, bait, ["--stdio", "--node-hook", ...(opts.deep ? ["--deep"] : []), "--", "node", install.bin, ...(opts.args ?? [])], true);
  }
  const runMs = Date.now() - tr;
  if (probe) {
    phases.push("run");
    log(`probe ${runMs} ms status ${probe.transcript?.status ?? "none"}: ${probe.transcript?.toolsA.length ?? 0} tools, ${probe.transcript?.calls.length ?? 0} calls, ${probe.events.dns.length} dns, ${probe.events.net.length} net`);
    const runLeaks = extractLeaks(probe.events.dns, probe.events.net, bait);
    emitAll(placeDrafts(phaseDrafts({ ...probe.events, leaks: runLeaks, transcript: probe.transcript, phaseEnd: Date.now() }), tr - t0 + 300, Date.now() - t0 - 100));
    if (probe.transcript && probe.transcript.status !== "ok") emit("probe", `MCP probe ${probe.transcript.status}: ${probe.transcript.errors[0] ?? ""}`.slice(0, 160), { status: probe.transcript.status });
  }

  const events: Recording["events"] = {
    dns: [...(install?.events.dns ?? []), ...(probe?.events.dns ?? [])],
    net: [...(install?.events.net ?? []), ...(probe?.events.net ?? [])],
    fileReads: [...(install?.events.fileReads ?? []), ...(probe?.events.fileReads ?? [])],
    fs: [...(install?.events.fs ?? []), ...(probe?.events.fs ?? [])],
  };
  const leaks = extractLeaks(events.dns, events.net, bait);
  // context markers: work files and env note from the bait, plus the box hostname (net only: a DNS lookup of
  // one's own hostname is not data leaving)
  const markers = [...(bait.markers ?? [])];
  const host = typeof boot.hostname === "string" && boot.hostname.length >= 8 ? boot.hostname : null;
  const hostMarker = host ? [{ name: "box_hostname", token: host, location: "hostname" }] : [];
  const markerHits = [...extractLeaks(events.dns, events.net, { canaries: markers }), ...extractLeaks([], events.net, { canaries: hostMarker })];
  const stdio = target.kind !== "http";
  const rec: Recording = {
    target: target.raw,
    kind: target.kind,
    phases,
    allowHosts: { install: needsInstall ? INSTALL_ALLOW : [], run: [] },
    transcript: probe?.transcript ?? null,
    events,
    leaks,
    signals: {
      network: stdio,
      dns: stdio,
      atime: stdio && boot.atime === "ok",
      strace: !!(install?.straceAvailable || probe?.straceAvailable),
      fsHook: stdio,
    },
    wellknown: (await opts.wk) ?? undefined,
    markers: [...markers, ...hostMarker],
    markerHits,
    deep: !!opts.deep && target.kind !== "http",
    installFailed: install && !install.ok ? `npm install failed (exit ${install.exitCode}): ${install.stderrExcerpt.replace(/\s+/g, " ").slice(-200)}` : null,
  };
  const ev = evaluate(rec);
  const nBlock = ev.findings.filter((f) => f.severity === "block").length;
  const nWarn = ev.findings.filter((f) => f.severity === "warn").length;
  emit("rules", `rules evaluated: ${ev.findings.length} finding(s), ${nBlock} block, ${nWarn} warn`, { findings: ev.findings.length, block: nBlock, warn: nWarn });
  const top = ev.findings.find((f) => f.severity !== "info");
  emit("verdict", `${ev.verdict}${ev.inconclusive ? `: ${ev.inconclusive}` : top ? `: ${top.title}` : ""}`.slice(0, 200), { verdict: ev.verdict });
  const { events: _e, ...installSummary } = install ?? ({ events: null } as unknown as InstallResult);
  return {
    target: opts.reportAs?.raw ?? target.raw,
    kind: opts.reportAs?.kind ?? target.kind,
    testedAs: opts.reportAs ? target.raw : null,
    wellknown: wellknownSection(rec.wellknown, rec.transcript?.toolsA),
    sandbox: { id: sb.id, provider: sb.provider, warm: opts.createMs === 0 && !!opts.t0, createMs: opts.createMs ?? null, destroyed: false },
    sandboxId: sb.id,
    provider: sb.provider,
    timings: { create: opts.createMs ?? 0, bootstrap: bootstrapMs, install: install?.ms ?? 0, run: runMs, total: Date.now() - t0 },
    install: install ? installSummary : null,
    transcript: rec.transcript,
    events,
    leaks,
    bootstrap: boot,
    ...ev,
  };
}

/** A result for a target nothing could be run against. */
function unknownResult(raw: string, reason: string, ctx: WkContext | null, t0: number): CheckResult {
  const rec: Recording = {
    target: raw, kind: "http", phases: [], allowHosts: {}, transcript: null,
    events: { dns: [], net: [], fileReads: [], fs: [] }, leaks: [],
    signals: { network: false, dns: false, atime: false, strace: false, fsHook: false },
    wellknown: ctx,
  };
  const findings = [
    { rule: "untestable", severity: "info" as const, title: "Nothing to test", detail: reason, evidence: [] },
    ...wellknownRules(rec, []),
  ];
  return {
    verdict: "UNKNOWN",
    findings,
    coverage: { toolsSeen: 0, toolsCalled: 0, callsMade: 0, phasesRun: [], signals: rec.signals, probeStatus: null },
    limits: ["no sandbox run: Polygraph needs an npm package or a reachable endpoint to test"],
    toolSurfaceHash: null,
    inconclusive: null,
    target: raw, kind: "wk", testedAs: null,
    wellknown: wellknownSection(ctx, null),
    sandbox: null,
    sandboxId: "", provider: null,
    timings: { create: 0, bootstrap: 0, install: 0, run: 0, total: Date.now() - t0 },
    install: null, transcript: null, events: rec.events, leaks: [], bootstrap: null,
  };
}

/** Resolve a wk: handle to what Polygraph can run: the npm package, else the remote endpoint. */
export function resolveWellknownTarget(ctx: WkContext): SandboxTarget | { unknown: string } {
  const f = ctx.facts;
  if (!f) return { unknown: ctx.error ?? "not indexed by Wellknown" };
  const pkg = f.packageFacts;
  if (pkg && pkg.registry === "npm") {
    const spec = pkg.latestVersion ? `${pkg.name}@${pkg.latestVersion}` : pkg.name;
    try {
      const t = parseTarget(`npm:${spec}`);
      if (t.kind === "npm") return t;
    } catch {
      /* invalid package name: fall through */
    }
  }
  if (f.primaryEndpointUrl && /^https?:\/\//.test(f.primaryEndpointUrl)) {
    try {
      const t = parseTarget(f.primaryEndpointUrl);
      if (t.kind === "http") return t;
    } catch {
      /* invalid URL */
    }
  }
  return { unknown: "the Wellknown record has neither an npm package nor a probeable http(s) endpoint" };
}

export async function check(raw: string, opts: CheckOptions = {}): Promise<CheckResult> {
  const t0 = Date.now();
  const emit = (stage: string, msg: string, data?: Record<string, unknown>) => opts.onEvent?.({ t: Date.now() - t0, stage, msg, ...(data ? { data } : {}) });
  const wkEvent = (ctx: WkContext | null) => {
    if (!ctx) return;
    const f = ctx.facts;
    emit("wellknown", f ? `Wellknown: ${escapeThirdParty(f.handle, 80)} is ${f.status ?? "unknown"}${f.claimVerified ? ", owner verified" : ""}` : "not indexed by Wellknown",
      f ? { handle: escapeThirdParty(f.handle, 80), status: f.status, claimVerified: f.claimVerified, observedHash: ctx.tools?.current?.hash ?? null } : { handle: null });
  };
  const target = parseTarget(raw);
  let inner: SandboxTarget;
  let wk: Promise<WkContext | null> | WkContext | null = null;
  let reportAs: { raw: string; kind: Target["kind"] } | undefined;
  if (target.kind === "wk") {
    const ctx = await contextForHandle(target.handle);
    opts.log?.(`wellknown ${target.handle}: ${ctx.facts ? `status ${ctx.facts.status}, package ${ctx.facts.packageFacts?.name ?? "-"}, endpoint ${ctx.facts.primaryEndpointUrl ?? "-"}` : "not found"}`);
    wkEvent(ctx);
    const r = resolveWellknownTarget(ctx);
    if ("unknown" in r) {
      if (opts.sandbox) await destroy(opts.sandbox.id).catch(() => {});
      const u = unknownResult(raw, r.unknown, ctx, t0);
      emit("verdict", `UNKNOWN: ${r.unknown}`, { verdict: "UNKNOWN" });
      return u;
    }
    inner = r;
    wk = ctx;
    reportAs = { raw, kind: "wk" };
  } else {
    inner = target;
    // look the target up on Wellknown while the sandbox runs (shared rate-limited queue)
    if (opts.wellknown !== false && target.kind !== "fixture") {
      wk = contextForTarget(target.kind, target.kind === "npm" ? target.pkg : target.url);
      void wk.then(wkEvent, () => {});
    }
  }
  if (opts.sandbox) {
    // a warm sandbox: already running and bootstrapped once
    const sb = opts.sandbox;
    emit("sandbox", `using a warm sandbox ${sb.id.slice(0, 16)}… on ${sb.provider ?? "?"}`, { provider: sb.provider, warm: true });
    let r: CheckResult | null = null;
    try {
      r = await checkOnSandbox(sb, inner, { ...opts, createMs: 0, wk, reportAs, t0 });
    } finally {
      const ok = await destroy(sb.id).then(() => true, () => false);
      if (r) r.sandbox = { id: sb.id, provider: sb.provider, warm: true, createMs: null, destroyed: ok };
      emit("sandbox", ok ? "sandbox destroyed" : "sandbox destroy failed (it expires on its own ttl)");
    }
    return r!;
  }
  emit("sandbox", "sandbox requested from Sandcovery");
  try {
    const r = await withSandbox(
      async (sb, { createMs }) => {
        opts.log?.(`sandbox ${sb.id} running on ${sb.provider} after ${createMs} ms${reportAs ? ` (testing ${inner.raw})` : ""}`);
        emit("sandbox", `sandbox running on ${sb.provider ?? "?"} after ${(createMs / 1000).toFixed(1)} s${reportAs ? `; testing ${inner.raw}` : ""}`, { provider: sb.provider, createMs });
        return checkOnSandbox(sb, inner, { ...opts, createMs, wk, reportAs, t0 });
      },
      { ttlSeconds: opts.ttlSeconds ?? 300 },
    );
    // withSandbox has destroyed the box by now; a failed DELETE is recorded, not hidden
    r.sandbox = { id: r.sandboxId, provider: r.provider, warm: false, createMs: r.timings.create, destroyed: !failedDestroys.has(r.sandboxId) };
    return r;
  } finally {
    emit("sandbox", "sandbox destroyed");
  }
}
