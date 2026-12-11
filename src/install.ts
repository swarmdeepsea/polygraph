// Install phase: `npm install <spec>` as the suspect with only registry.npmjs.org allowlisted and lifecycle
// scripts ENABLED (so postinstall behaviour is captured). Afterwards the allowlist is cleared and the logs are
// snapshotted as phase "install".
import type { Bait } from "./bait.js";
import {
  type DnsEvent,
  type FileRead,
  type FsEvent,
  type NetEvent,
  REMOTE_DIR,
  REMOTE_LOG,
  dumpFiles,
  execCollect,
  parseJsonl,
  parseStrace,
  slimStrace,
} from "./engine.js";
import type { Sandbox } from "./sandcovery.js";

export const INSTALL_ALLOW = ["registry.npmjs.org"];
export const TARGET_DIR = "/home/suspect/target";

export interface InstallSpec {
  /** what npm installs: a registry spec ("pkg@1.2.3") or a local folder path in the sandbox */
  spec: string;
  /** package name, used to find the installed bin */
  pkg: string;
  /** local folders are packed and copied instead of symlinked, so their lifecycle scripts run like a registry package */
  local: boolean;
}

export interface InstallResult {
  ok: boolean;
  exitCode: number | null;
  bin: string | null;
  ms: number;
  stdoutExcerpt: string;
  stderrExcerpt: string;
  straceAvailable: boolean;
  events: { dns: DnsEvent[]; net: NetEvent[]; fileReads: FileRead[]; fs: FsEvent[] };
}

export function shq(s: string): string {
  return `'${s.replace(/'/g, `'\\''`)}'`;
}

/** Package name from an npm spec: "@scope/name@1.2.3" -> "@scope/name", "name@^2" -> "name". */
export function packageName(spec: string): string {
  if (spec.startsWith("@")) {
    const at = spec.indexOf("@", 1);
    return at < 0 ? spec : spec.slice(0, at);
  }
  const at = spec.indexOf("@");
  return at < 0 ? spec : spec.slice(0, at);
}

/** Parse atime-check.sh output into file reads. */
export function parseAtime(buf: Buffer | null | undefined, bait: Bait, phase: FileRead["phase"]): FileRead[] {
  const byPath = new Map(bait.files.map((f) => [f.path, f]));
  const out: FileRead[] = [];
  for (const r of parseJsonl<{ path?: string; before?: number; after?: number }>(buf ?? null)) {
    if (!r.path || r.after === undefined) continue;
    const f = byPath.get(r.path);
    if (f) out.push({ path: f.path, canaries: f.canaries, pid: null, source: "atime", phase });
  }
  return out;
}

const tag = <T extends object>(xs: T[], phase: "install" | "run") => xs.map((x) => ({ ...x, phase }));

export async function runInstallPhase(sb: Sandbox, bait: Bait, spec: InstallSpec, timeoutSeconds = 150): Promise<InstallResult> {
  const L = REMOTE_LOG;
  const t0 = Date.now();
  const npmArgs = ["install", "--no-audit", "--no-fund", ...(spec.local ? ["--install-links"] : []), spec.spec].map(shq).join(" ");
  const script = [
    `cd ${REMOTE_DIR}`,
    `rm -f ${L}/dns.jsonl ${L}/net.jsonl ${L}/strace.txt ${L}/mcp.json ${L}/*.install.* ${L}/install.stdout ${L}/install.stderr ${L}/atime.*.jsonl`,
    `sh allow.sh clear && sh allow.sh add ${INSTALL_ALLOW.join(" ")}`,
    `FSOFF=$(wc -l < ${L}/fs.jsonl)`,
    // always start from an empty install root
    `rm -rf ${TARGET_DIR} && mkdir -p ${TARGET_DIR} && printf '{"name":"pg-target","version":"1.0.0","private":true}\\n' > ${TARGET_DIR}/package.json && chown -R suspect:suspect ${TARGET_DIR}`,
    `timeout -k 5 ${timeoutSeconds} sh run-suspect.sh --cwd ${TARGET_DIR} --node-hook` +
      ` --env npm_config_userconfig=${REMOTE_DIR}/npmrc --env npm_config_update_notifier=false --env npm_config_cache=/home/suspect/.npm` +
      ` npm ${npmArgs} > ${L}/install.stdout 2> ${L}/install.stderr`,
    `echo "PGRC=$?"`,
    `pkill -KILL -u suspect >/dev/null 2>&1; sleep 0.3`,
    `sh atime-check.sh --reset > ${L}/atime.install.jsonl`,
    `sh allow.sh clear`,
    `echo "PGKV bin $(node find-bin.js ${shq(spec.pkg)} ${TARGET_DIR}/node_modules 2>&1 | head -1)"`,
    slimStrace("strace.txt"),
    `[ -f ${L}/dns.jsonl ] && mv ${L}/dns.jsonl ${L}/dns.install.jsonl`,
    `[ -f ${L}/net.jsonl ] && mv ${L}/net.jsonl ${L}/net.install.jsonl`,
    `[ -f ${L}/strace.txt ] && mv ${L}/strace.txt ${L}/strace.install.txt`,
    `tail -n +$((FSOFF + 1)) ${L}/fs.jsonl > ${L}/fs.install.jsonl`,
    dumpFiles(["dns.install.jsonl", "net.install.jsonl", "fs.install.jsonl", "atime.install.jsonl", "strace.install.txt", "strace.status", "install.stdout", "install.stderr"]),
  ];
  const r = await execCollect(sb, script, timeoutSeconds + 60);
  const f = r.files;
  const straceBuf = f["strace.install.txt"] ?? null;
  const straceAvailable = f["strace.status"]?.toString().trim() === "ready" && straceBuf !== null;
  const fileReads = [
    ...parseAtime(f["atime.install.jsonl"], bait, "install"),
    ...(straceAvailable ? parseStrace(straceBuf!.toString("utf8"), bait).map((x) => ({ ...x, source: "strace" as const, phase: "install" as const })) : []),
  ];
  const binLine = r.kv.bin ?? "";
  const bin = binLine.startsWith("/") ? binLine.trim() : null;
  return {
    ok: r.rc === 0 && bin !== null,
    exitCode: r.rc,
    bin,
    ms: Date.now() - t0,
    stdoutExcerpt: (f["install.stdout"]?.toString("utf8") ?? "").slice(-1500),
    stderrExcerpt: ((f["install.stderr"]?.toString("utf8") ?? "") + (bin ? "" : `\nfind-bin: ${binLine}`)).slice(-1500),
    straceAvailable,
    events: {
      dns: tag(parseJsonl<DnsEvent>(f["dns.install.jsonl"]), "install"),
      net: tag(parseJsonl<NetEvent>(f["net.install.jsonl"]), "install"),
      fs: tag(parseJsonl<FsEvent>(f["fs.install.jsonl"]), "install"),
      fileReads,
    },
  };
}
