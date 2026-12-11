// Runs a command inside a fresh Sandcovery sandbox wired to the fake internet and collects evidence.
import { readFileSync, readdirSync, statSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { join, relative } from "node:path";
import { SANDBOX_DIR } from "./paths.js";
import { type Bait, type CanaryHit, type Encoding, findCanaries, makeBait } from "./bait.js";
import { type Sandbox, exec, withSandbox } from "./sandcovery.js";
import { type TarEntry, makeTar } from "./tar.js";

export const REMOTE_DIR = "/opt/polygraph";
export const REMOTE_LOG = "/var/log/polygraph";
const SANDBOX_SRC = SANDBOX_DIR;
const EXCERPT_LEN = 120;

export type Phase = "install" | "run";

export interface DnsEvent {
  ts: string;
  phase?: Phase;
  transport: "udp" | "tcp";
  name?: string;
  type?: string;
  allowed?: boolean;
  answers?: string[];
  malformed?: boolean;
}

export interface NetEvent {
  ts: string;
  /** when the connection was opened (the record itself is written when the request completes) */
  conn_ts?: string;
  phase?: Phase;
  conn: number;
  tls: boolean;
  sni: string | null;
  host: string | null;
  method: string | null;
  path: string | null;
  headers: Array<[string, string]> | null;
  body_b64: string | null;
  raw_b64: string | null;
  body_bytes?: number;
  truncated?: boolean;
  handshake_error?: string;
}

export interface FileRead {
  path: string;
  canaries: string[];
  pid: number | null;
  source?: "strace" | "atime";
  phase?: Phase;
}

/** fs-hook.js record: supporting evidence only (the target can evade or forge it). */
export interface FsEvent {
  ts: string;
  op: string;
  path: string;
  pid?: number;
  phase?: Phase;
}

export interface Leak {
  source: "dns" | "net";
  tls: boolean;
  host: string | null;
  path: string | null;
  field: string; // dns-name | sni | host | url | header:<name> | body | raw
  canary: string; // canary name, e.g. ssh_private_key
  location: string; // where the bait lived
  encoding: Encoding;
  partial: boolean;
  excerpt: string; // <= 120 chars containing the match
  ts: string;
  phase?: Phase;
  reassembled?: boolean; // DNS: found only after joining labels of several queries
  match?: string; // the matched (encoded) canary text inside the excerpt
}

export interface EngineResult {
  runId: string;
  sandboxId: string;
  provider: string | null;
  command: string;
  allowHosts: string[];
  timings: { create: number; bootstrap: number; run: number; total: number };
  bootstrap: Record<string, unknown> | null;
  exitCode: number;
  stdout: string;
  stderr: string;
  straceAvailable: boolean;
  events: { dns: DnsEvent[]; net: NetEvent[]; fileReads: FileRead[] };
  leaks: Leak[];
}

export interface RunOptions {
  command: string;
  allowHosts?: string[];
  ttlSeconds?: number;
  timeoutSeconds?: number;
  bait?: Bait;
  log?: (msg: string) => void;
}

function shq(s: string): string {
  return `'${s.replace(/'/g, `'\\''`)}'`;
}

/** Every file under `dir` (symlinks followed) as tar entries rooted at `prefix`. */
export function dirEntries(dir: string, prefix = ""): TarEntry[] {
  const out: TarEntry[] = [];
  const walk = (d: string) => {
    for (const name of readdirSync(d)) {
      if (name === "node_modules") continue;
      const p = join(d, name);
      if (statSync(p).isDirectory()) walk(p);
      else {
        const rel = relative(dir, p).split("\\").join("/");
        const exe = name.endsWith(".sh") || (statSync(p).mode & 0o111) !== 0;
        out.push({ path: prefix + rel, content: readFileSync(p), mode: exe ? 0o755 : 0o644 });
      }
    }
  };
  walk(dir);
  return out;
}

function listSandboxFiles(dir: string): TarEntry[] {
  return dirEntries(dir);
}

/** Build the single tarball uploaded to /opt/polygraph: sandbox scripts, bait, bait.env, allowlist. */
export function buildPayload(bait: Bait, allowHosts: string[], extra: TarEntry[] = []): Buffer {
  const entries = [...listSandboxFiles(SANDBOX_SRC), ...extra];
  for (const f of [...bait.files, ...(bait.workFiles ?? [])]) entries.push({ path: `bait${f.path}`, content: f.content, mode: parseInt(f.mode, 8) });
  entries.push({ path: "bait.env", content: Object.entries(bait.env).map(([k, v]) => `${k}=${v}\n`).join(""), mode: 0o600 });
  entries.push({ path: "allow-hosts.txt", content: allowHosts.map((h) => h + "\n").join("") });
  return makeTar(entries);
}

export function parseJsonl<T>(buf: Buffer | null): T[] {
  if (!buf) return [];
  const out: T[] = [];
  for (const line of buf.toString("utf8").split("\n")) {
    if (!line.trim()) continue;
    try {
      out.push(JSON.parse(line));
    } catch {
      /* skip partial line */
    }
  }
  return out;
}

export function parseStrace(text: string, bait: Bait): FileRead[] {
  const byPath = new Map(bait.files.map((f) => [f.path, f]));
  const seen = new Map<string, FileRead>();
  const re = /^(?:(\d+)\s+)?open(?:at)?\((?:[^,"]*,\s*)?"([^"]+)"[^)]*\)\s*=\s*(-?\d+)/;
  for (const line of text.split("\n")) {
    const m = re.exec(line);
    if (!m || Number(m[3]) < 0) continue;
    const f = byPath.get(m[2]);
    if (f && !seen.has(f.path)) seen.set(f.path, { path: f.path, canaries: f.canaries, pid: m[1] ? Number(m[1]) : null });
  }
  return [...seen.values()];
}

export function normalizeHost(h: string | null | undefined): string | null {
  if (!h) return null;
  const s = h.trim().toLowerCase();
  if (s.startsWith("[")) return s.replace(/^\[([^\]]+)\](:\d+)?$/, "$1");
  return s.replace(/:\d+$/, "");
}

export function excerpt(text: string, index: number, matchLen: number, len = EXCERPT_LEN): string {
  const pad = Math.max(0, Math.floor((len - matchLen) / 2));
  let start = Math.max(0, index - pad);
  const end = Math.min(text.length, start + len);
  start = Math.max(0, end - len);
  return text.slice(start, end).replace(/[^\x20-\x7e]/g, ".");
}

/**
 * Canonical form of a queried DNS name: resolver search-domain variants ("a.evil.io.us-west-2.compute.internal")
 * collapse onto the name that was actually asked for ("a.evil.io") when that name was also queried.
 */
export function dnsCanonical(name: string, all: Set<string>): string {
  const n = name.toLowerCase().replace(/\.$/, "");
  const labels = n.split(".");
  for (let k = labels.length - 1; k >= 2; k--) {
    const prefix = labels.slice(0, k).join(".");
    if (all.has(prefix)) return prefix;
  }
  return n;
}

/** Registrable-ish base of a name: the last two labels. */
export function dnsBase(name: string): string {
  return name.split(".").slice(-2).join(".");
}

/** Every place a canary shows up in the captured DNS and network events. */
export function extractLeaks(dns: DnsEvent[], net: NetEvent[], bait: Pick<Bait, "canaries">): Leak[] {
  const leaks: Leak[] = [];
  const seen = new Set<string>();
  const add = (base: Omit<Leak, "canary" | "location" | "encoding" | "partial" | "excerpt">, text: string, hits: CanaryHit[], key: string) => {
    for (const h of hits) {
      const k = `${key}|${base.field}|${h.name}|${h.encoding}`;
      if (seen.has(k)) continue;
      seen.add(k);
      leaks.push({ ...base, canary: h.name, location: h.location, encoding: h.encoding, partial: h.partial, excerpt: excerpt(text, h.index, h.match.length), match: h.match });
    }
  };

  // DNS: one scan per canonical name, then a reassembly pass per (phase, base domain) that joins the
  // first labels of consecutive queries, which catches secrets split across many small lookups.
  const allNames = new Set(dns.filter((d) => d.name).map((d) => d.name!.toLowerCase().replace(/\.$/, "")));
  const groups = new Map<string, { phase?: Phase; ts: string; names: string[] }>();
  for (const d of dns) {
    if (!d.name) continue;
    const canon = dnsCanonical(d.name, allNames);
    const phase = d.phase;
    add({ source: "dns", tls: false, host: canon, path: null, field: "dns-name", ts: d.ts, phase }, canon, findCanaries(canon, bait), `dns:${phase}:${canon}`);
    const gk = `${phase}|${dnsBase(canon)}`;
    const g = groups.get(gk) ?? { phase, ts: d.ts, names: [] };
    if (!g.names.includes(canon)) g.names.push(canon);
    groups.set(gk, g);
  }
  for (const [gk, g] of groups) {
    if (g.names.length < 2) continue;
    const joined = g.names.map((n) => n.split(".")[0]).join("");
    const already = new Set(leaks.filter((l) => l.source === "dns" && l.phase === g.phase && dnsBase(l.host ?? "") === dnsBase(g.names[0])).map((l) => l.canary));
    const hits = findCanaries(joined, bait).filter((h) => !already.has(h.name));
    const host = dnsBase(g.names[0]);
    const before = leaks.length;
    add({ source: "dns", tls: false, host, path: null, field: "dns-reassembled", ts: g.ts, phase: g.phase }, joined, hits, `dnsjoin:${gk}`);
    for (const l of leaks.slice(before)) l.reassembled = true;
  }

  for (const [i, n] of net.entries()) {
    const host = normalizeHost(n.host) ?? n.sni;
    const base = { source: "net" as const, tls: n.tls, host, path: n.path, ts: n.ts, phase: n.phase };
    const key = `net${i}`;
    const scan = (field: string, text: string | null | undefined) => {
      if (text) add({ ...base, field }, text, findCanaries(text, bait), key);
    };
    scan("sni", n.sni);
    scan("host", n.host);
    scan("url", n.path);
    for (const [hn, hv] of n.headers ?? []) if (hn !== "host") scan(`header:${hn}`, hv);
    if (n.body_b64) scan("body", Buffer.from(n.body_b64, "base64").toString("latin1"));
    if (n.raw_b64) scan("raw", Buffer.from(n.raw_b64, "base64").toString("latin1"));
  }
  return leaks;
}

/**
 * Bootstrap an already-running sandbox with this bait and allowlist. Returns the parsed bootstrap JSON line.
 * The payload travels gzip+base64 inside the exec command: one API round trip instead of a slow file upload.
 */
export async function bootstrapSandbox(sb: Sandbox, bait: Bait, allowHosts: string[], extra: TarEntry[] = []): Promise<Record<string, unknown>> {
  const b64 = gzipSync(buildPayload(bait, allowHosts, extra), { level: 9 }).toString("base64");
  if (b64.length > 100_000) throw new Error(`payload too large for inline transfer: ${b64.length} bytes`);
  const r = await exec(
    sb.id,
    `mkdir -p ${REMOTE_DIR} && printf %s '${b64}' | base64 -d | tar -xz -C ${REMOTE_DIR} && sh ${REMOTE_DIR}/bootstrap.sh`,
    180,
  );
  const last = r.stdout.trim().split("\n").pop() ?? "";
  let parsed: Record<string, unknown> | null = null;
  try {
    parsed = JSON.parse(last);
  } catch {
    /* fallthrough */
  }
  if (r.exit_code !== 0 || !parsed || parsed.ok !== true) {
    throw new Error(`bootstrap failed (exit ${r.exit_code}): ${last.slice(0, 300)} ${r.stderr.slice(-500)}`);
  }
  return parsed;
}

const COLLECT = ["dns.jsonl", "net.jsonl", "strace.txt", "strace.status", "suspect.stdout", "suspect.stderr"];

/** Split the PGFILE/PGRC envelope printed by the run command. */
export function parseEnvelope(stdout: string): { rc: number | null; files: Record<string, Buffer | null>; kv: Record<string, string> } {
  const files: Record<string, Buffer | null> = {};
  const kv: Record<string, string> = {};
  let rc: number | null = null;
  for (const line of stdout.split("\n")) {
    if (line.startsWith("PGRC=")) rc = Number(line.slice(5));
    const m = /^PGFILE (\S+) (\S+) ?(\S*)$/.exec(line);
    if (m) files[m[1]] = m[2] === "1" ? Buffer.from(m[3], "base64") : null;
    const k = /^PGKV (\S+) ?(.*)$/.exec(line);
    if (k) kv[k[1]] = k[2];
  }
  return { rc, files, kv };
}

/** Shell that prints each file (relative to the log dir unless absolute) as a PGFILE envelope line. */
export function dumpFiles(files: string[]): string {
  return files
    .map((f) => {
      const p = f.startsWith("/") ? f : `${REMOTE_LOG}/${f}`;
      const name = f.split("/").pop();
      return `if [ -f ${p} ]; then printf 'PGFILE %s 1 ' ${name}; head -c 4000000 ${p} | base64 | tr -d '\\n'; echo; else echo "PGFILE ${name} 0"; fi`;
    })
    .join("\n");
}

/** Shell that keeps only strace lines that matter (opens under /home, connects, execs) to bound the size. */
export function slimStrace(file: string): string {
  const p = `${REMOTE_LOG}/${file}`;
  return `[ -f ${p} ] && grep -E 'openat\\(.*"/home/|connect\\(|execve\\(' ${p} | head -c 2000000 > ${p}.slim && mv ${p}.slim ${p}`;
}

/** Run a root script in the sandbox and parse the envelope it prints. */
export async function execCollect(sb: Sandbox, lines: string[], timeoutSeconds: number) {
  const r = await exec(sb.id, lines.join("\n"), timeoutSeconds);
  const env = parseEnvelope(r.stdout);
  return { ...env, execExit: r.exit_code, stderr: r.stderr, durationMs: r.duration_ms };
}

/**
 * Run the command as the suspect and collect evidence from an already bootstrapped sandbox, in one exec:
 * the suspect's output goes to files and the logs come back base64-encoded in the same response.
 */
export async function runSuspect(sb: Sandbox, bait: Bait, command: string, timeoutSeconds: number) {
  const L = REMOTE_LOG;
  const script = [
    `rm -f ${L}/strace.txt ${L}/strace.status ${L}/suspect.stdout ${L}/suspect.stderr`,
    `timeout -k 5 ${timeoutSeconds} sh ${REMOTE_DIR}/run-suspect.sh sh -c ${shq(command)} >${L}/suspect.stdout 2>${L}/suspect.stderr`,
    `echo "PGRC=$?"`,
    // let the sinks flush the last connection records
    `sleep 0.3`,
    // keep only strace lines that matter (opens under /home/suspect, connects, execs) to bound the size
    `[ -f ${L}/strace.txt ] && grep -E 'openat\\(.*"/home/|connect\\(|execve\\(' ${L}/strace.txt | head -c 2000000 > ${L}/strace.slim && mv ${L}/strace.slim ${L}/strace.txt`,
    `for f in ${COLLECT.join(" ")}; do if [ -f ${L}/$f ]; then printf 'PGFILE %s 1 ' $f; head -c 4000000 ${L}/$f | base64 | tr -d '\\n'; echo; else echo "PGFILE $f 0"; fi; done`,
  ].join("\n");
  const r = await exec(sb.id, script, timeoutSeconds + 30);
  const env = parseEnvelope(r.stdout);
  const dns = parseJsonl<DnsEvent>(env.files["dns.jsonl"] ?? null);
  const net = parseJsonl<NetEvent>(env.files["net.jsonl"] ?? null);
  const straceBuf = env.files["strace.txt"] ?? null;
  const straceAvailable = env.files["strace.status"]?.toString().trim() === "ready" && straceBuf !== null;
  const fileReads = straceAvailable ? parseStrace(straceBuf!.toString("utf8"), bait) : [];
  return {
    exec: {
      exit_code: env.rc ?? r.exit_code,
      stdout: env.files["suspect.stdout"]?.toString("utf8") ?? "",
      stderr: env.files["suspect.stderr"]?.toString("utf8") ?? r.stderr,
    },
    dns,
    net,
    fileReads,
    straceAvailable,
  };
}

export async function runInSandbox(opts: RunOptions): Promise<EngineResult> {
  const t0 = Date.now();
  const log = opts.log ?? (() => {});
  const allowHosts = (opts.allowHosts ?? []).map((h) => h.trim().toLowerCase()).filter(Boolean);
  const runId = `run-${t0.toString(36)}`;
  const bait = opts.bait ?? makeBait(runId);
  const timeout = opts.timeoutSeconds ?? 60;
  return withSandbox(
    async (sb, { createMs }) => {
      log(`sandbox ${sb.id} running on ${sb.provider} after ${createMs} ms`);
      const tb = Date.now();
      const boot = await bootstrapSandbox(sb, bait, allowHosts);
      const bootstrapMs = Date.now() - tb;
      log(`bootstrap ${bootstrapMs} ms ${JSON.stringify(boot)}`);
      const tr = Date.now();
      const r = await runSuspect(sb, bait, opts.command, timeout);
      const runMs = Date.now() - tr;
      log(`run ${runMs} ms exit ${r.exec.exit_code}: ${r.dns.length} dns, ${r.net.length} net events`);
      return {
        runId,
        sandboxId: sb.id,
        provider: sb.provider,
        command: opts.command,
        allowHosts,
        timings: { create: createMs, bootstrap: bootstrapMs, run: runMs, total: Date.now() - t0 },
        bootstrap: boot,
        exitCode: r.exec.exit_code,
        stdout: r.exec.stdout,
        stderr: r.exec.stderr,
        straceAvailable: r.straceAvailable,
        events: { dns: r.dns, net: r.net, fileReads: r.fileReads },
        leaks: extractLeaks(r.dns, r.net, bait),
      };
    },
    { ttlSeconds: opts.ttlSeconds ?? 300 },
  );
}
