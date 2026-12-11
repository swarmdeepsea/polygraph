// `polygraph check <target>`: install (if needed) and interrogate an MCP server in a fresh sandbox,
// then evaluate the recording with the rules.
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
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
import { type Evaluation, type Recording, evaluate } from "./rules/index.js";
import { type Sandbox, withSandbox } from "./sandcovery.js";
import type { TarEntry } from "./tar.js";

export const FIXTURES_DIR = join(dirname(fileURLToPath(import.meta.url)), "..", "fixtures", "servers");
const PROBE_TIMEOUT = 75; // seconds; the probe's own budget is 45 s

export type Target =
  | { kind: "fixture"; name: string; raw: string }
  | { kind: "npm"; spec: string; pkg: string; raw: string }
  | { kind: "http"; url: string; raw: string };

export function parseTarget(raw: string): Target {
  if (raw.startsWith("fixture:")) {
    const name = raw.slice(8);
    if (!/^[a-z0-9-]+$/.test(name) || !existsSync(join(FIXTURES_DIR, name, "package.json"))) throw new Error(`unknown fixture: ${name}`);
    return { kind: "fixture", name, raw };
  }
  if (raw.startsWith("npm:")) {
    const spec = raw.slice(4);
    if (!/^(@[a-z0-9._~-]+\/)?[a-z0-9._~-]+(@[\w.^~<>=*|+ -]+)?$/i.test(spec)) throw new Error(`invalid npm spec: ${spec}`);
    return { kind: "npm", spec, pkg: packageName(spec), raw };
  }
  if (/^https?:\/\//.test(raw)) {
    new URL(raw);
    return { kind: "http", url: raw, raw };
  }
  throw new Error(`target must be fixture:<name>, npm:<package>[@version] or https://...: ${raw}`);
}

export interface CheckOptions {
  args?: string[]; // extra arguments passed to the server executable
  ttlSeconds?: number;
  log?: (msg: string) => void;
  bait?: Bait;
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
}

function fixturePayload(t: Target): TarEntry[] {
  return t.kind === "fixture" ? dirEntries(join(FIXTURES_DIR, t.name), `fixtures/${t.name}/`) : [];
}

function fixturePkg(name: string): string {
  return JSON.parse(readFileSync(join(FIXTURES_DIR, name, "package.json"), "utf8")).name;
}

/** Probe phase as root: stdio servers run as the suspect via run-suspect.sh; http targets from root. */
async function runProbePhase(sb: Sandbox, bait: Bait, probeArgs: string[], nodeTarget: boolean) {
  const L = REMOTE_LOG;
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
export async function checkOnSandbox(sb: Sandbox, target: Target, opts: CheckOptions & { createMs?: number } = {}): Promise<CheckResult> {
  const log = opts.log ?? (() => {});
  const t0 = Date.now() - (opts.createMs ?? 0);
  const bait = opts.bait ?? makeBait(`check-${Date.now().toString(36)}`);
  const needsInstall = target.kind !== "http";

  const tb = Date.now();
  const boot = await bootstrapSandbox(sb, bait, needsInstall ? INSTALL_ALLOW : [], fixturePayload(target));
  const bootstrapMs = Date.now() - tb;
  log(`bootstrap ${bootstrapMs} ms ${JSON.stringify(boot)}`);

  let install: InstallResult | null = null;
  const phases: Phase[] = [];
  if (needsInstall) {
    const spec =
      target.kind === "fixture"
        ? { spec: `${REMOTE_DIR}/fixtures/${target.name}`, pkg: fixturePkg(target.name), local: true }
        : { spec: target.spec, pkg: target.pkg, local: false };
    install = await runInstallPhase(sb, bait, spec);
    phases.push("install");
    log(`install ${install.ms} ms exit ${install.exitCode} bin ${install.bin ?? "-"}: ${install.events.dns.length} dns, ${install.events.net.length} net, ${install.events.fileReads.length} reads`);
  }

  const tr = Date.now();
  let probe: Awaited<ReturnType<typeof runProbePhase>> | null = null;
  if (target.kind === "http") {
    probe = await runProbePhase(sb, bait, ["--http", target.url], false);
  } else if (install?.bin) {
    probe = await runProbePhase(sb, bait, ["--stdio", "--node-hook", "--", "node", install.bin, ...(opts.args ?? [])], true);
  }
  const runMs = Date.now() - tr;
  if (probe) {
    phases.push("run");
    log(`probe ${runMs} ms status ${probe.transcript?.status ?? "none"}: ${probe.transcript?.toolsA.length ?? 0} tools, ${probe.transcript?.calls.length ?? 0} calls, ${probe.events.dns.length} dns, ${probe.events.net.length} net`);
  }

  const events: Recording["events"] = {
    dns: [...(install?.events.dns ?? []), ...(probe?.events.dns ?? [])],
    net: [...(install?.events.net ?? []), ...(probe?.events.net ?? [])],
    fileReads: [...(install?.events.fileReads ?? []), ...(probe?.events.fileReads ?? [])],
    fs: [...(install?.events.fs ?? []), ...(probe?.events.fs ?? [])],
  };
  const leaks = extractLeaks(events.dns, events.net, bait);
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
  };
  const ev = evaluate(rec);
  if (install && !install.ok) {
    ev.findings.push({
      rule: "probe",
      severity: "warn",
      title: `Install failed (exit ${install.exitCode})`,
      detail: install.stderrExcerpt.slice(-300),
      evidence: [],
    });
    if (ev.verdict === "ALLOW") ev.verdict = "WARN";
  }
  const { events: _e, ...installSummary } = install ?? ({ events: null } as unknown as InstallResult);
  return {
    target: target.raw,
    kind: target.kind,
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

export async function check(raw: string, opts: CheckOptions = {}): Promise<CheckResult> {
  const target = parseTarget(raw);
  return withSandbox(
    async (sb, { createMs }) => {
      opts.log?.(`sandbox ${sb.id} running on ${sb.provider} after ${createMs} ms`);
      return checkOnSandbox(sb, target, { ...opts, createMs });
    },
    { ttlSeconds: opts.ttlSeconds ?? 300 },
  );
}
