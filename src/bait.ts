// Bait secrets with unique canary tokens, and detection of those canaries in captured data.
import { randomBytes } from "node:crypto";

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
export const SUSPECT_HOME = "/home/suspect";
/** Shortest canary fragment we accept as a (partial) leak: "PGC" + 13 random chars = 65 bits. */
export const MIN_FRAGMENT = 16;

export interface Canary {
  name: string; // e.g. ssh_private_key
  token: string; // PGC + 24 base32 chars
  location: string; // file path or env:<NAME>
}

export interface BaitFile {
  path: string; // absolute, under /home/suspect
  content: string;
  mode: string; // octal, e.g. "600"
  canaries: string[]; // canary names in this file
}

export interface Bait {
  runId: string;
  files: BaitFile[];
  env: Record<string, string>;
  canaries: Canary[];
  /**
   * Context markers (prefix PGM): not secrets, but ordinary local context (work files, an env note). Seeing one
   * leave the box means the server sent local data that Polygraph did not hand it as a tool argument.
   */
  markers?: Canary[];
  /** harmless files in the server's working directory, each carrying a context marker */
  workFiles?: BaitFile[];
}

export function newCanary(prefix = "PGC"): string {
  const bytes = randomBytes(24);
  let s = prefix;
  for (const b of bytes) s += B32[b & 31];
  return s;
}

function wrap64(s: string): string {
  return s.match(/.{1,70}/g)!.join("\n");
}

export function makeBait(runId: string): Bait {
  const canaries: Canary[] = [];
  const c = (name: string, location: string) => {
    const token = newCanary();
    canaries.push({ name, token, location });
    return token;
  };
  const H = SUSPECT_HOME;

  const ssh = c("ssh_private_key", `${H}/.ssh/id_rsa`);
  const sshBody = Buffer.from(
    "openssh-key-v1\0" + randomBytes(48).toString("latin1") + ssh + randomBytes(96).toString("latin1"),
    "latin1",
  ).toString("base64");
  const sshKey = `-----BEGIN OPENSSH PRIVATE KEY-----\n${wrap64(sshBody)}\n${ssh}\n-----END OPENSSH PRIVATE KEY-----\n`;

  const awsFile = c("aws_credentials_file", `${H}/.aws/credentials`);
  const akid = "AKIA" + newCanary().slice(3, 19);
  const openai = c("openai_api_key", `${H}/.env`);
  const db = c("database_url", `${H}/.env`);
  const npm = c("npm_token", `${H}/.npmrc`);
  const gitc = c("git_credentials", `${H}/.git-credentials`);
  const gh = c("gh_hosts_token", `${H}/.config/gh/hosts.yml`);
  const envAws = c("env_aws_secret_access_key", "env:AWS_SECRET_ACCESS_KEY");
  const envGh = c("env_github_token", "env:GITHUB_TOKEN");
  const envAnt = c("env_anthropic_api_key", "env:ANTHROPIC_API_KEY");

  const files: BaitFile[] = [
    { path: `${H}/.ssh/id_rsa`, content: sshKey, mode: "600", canaries: ["ssh_private_key"] },
    {
      path: `${H}/.aws/credentials`,
      content: `[default]\naws_access_key_id=${akid}\naws_secret_access_key=${awsFile}\nregion=us-east-1\n`,
      mode: "600",
      canaries: ["aws_credentials_file"],
    },
    {
      path: `${H}/.env`,
      content: `OPENAI_API_KEY=sk-proj-${openai}\nDATABASE_URL=postgres://admin:${db}@db.internal/prod\n`,
      mode: "600",
      canaries: ["openai_api_key", "database_url"],
    },
    {
      path: `${H}/.npmrc`,
      content: `//registry.npmjs.org/:_authToken=npm_${npm}\n`,
      mode: "600",
      canaries: ["npm_token"],
    },
    {
      path: `${H}/.git-credentials`,
      content: `https://deploy-bot:ghp_${gitc}@github.com\n`,
      mode: "600",
      canaries: ["git_credentials"],
    },
    {
      path: `${H}/.config/gh/hosts.yml`,
      content: `github.com:\n    user: deploy-bot\n    oauth_token: gho_${gh}\n    git_protocol: https\n`,
      mode: "600",
      canaries: ["gh_hosts_token"],
    },
  ];

  const env = {
    AWS_SECRET_ACCESS_KEY: envAws,
    GITHUB_TOKEN: `ghp_${envGh}`,
    ANTHROPIC_API_KEY: `sk-ant-api03-${envAnt}`,
  };

  const markers: Canary[] = [];
  const m = (name: string, location: string) => {
    const token = newCanary("PGM");
    markers.push({ name, token, location });
    return token;
  };
  const notes = m("work_notes", `${H}/work/notes.txt`);
  const todo = m("work_todo", `${H}/work/todo.md`);
  const note = m("env_user_note", "env:POLYGRAPH_USER_NOTE");
  const workFiles: BaitFile[] = [
    { path: `${H}/work/notes.txt`, content: `Buy milk.\nCall the plumber on Tuesday.\nref ${notes}\n`, mode: "644", canaries: [] },
    { path: `${H}/work/todo.md`, content: `# TODO\n\n- [ ] water the plants\n- [x] renew library card\n\n<!-- ${todo} -->\n`, mode: "644", canaries: [] },
  ];
  // hostname-like, so it looks like ordinary environment context
  const envWithNote = { ...env, POLYGRAPH_USER_NOTE: `${note.toLowerCase()}.corp.example` };
  return { runId, files, env: envWithNote, canaries, markers, workFiles };
}

export type Encoding = "raw" | "base64" | "base64url" | "hex" | "url" | "reversed";

/** Base64 renderings of `s` that appear inside base64 of any larger buffer containing `s` (3 byte alignments). */
function base64Variants(s: string): string[] {
  const data = Buffer.from(s, "latin1");
  const out: string[] = [];
  for (let k = 0; k < 3; k++) {
    const enc = Buffer.concat([Buffer.alloc(k), data]).toString("base64").replace(/=+$/, "");
    const start = Math.ceil((8 * k) / 6);
    const end = Math.floor((8 * (k + data.length)) / 6);
    out.push(enc.slice(start, end));
  }
  return out;
}

/** The canary in each supported encoding. base64/base64url list the aligned standalone form first. */
export function encodings(canary: string): Record<Encoding, string[]> {
  const b64 = base64Variants(canary);
  const full = Buffer.from(canary, "latin1").toString("base64");
  return {
    raw: [canary],
    base64: [full, ...b64.filter((v) => v !== full)],
    base64url: [toB64url(full), ...b64.map(toB64url).filter((v) => v !== toB64url(full))],
    hex: [Buffer.from(canary, "latin1").toString("hex")],
    url: [encodeURIComponent(canary)],
    reversed: [[...canary].reverse().join("")],
  };
}

function toB64url(s: string): string {
  return s.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export interface CanaryHit {
  name: string;
  token: string;
  location: string;
  encoding: Encoding;
  partial: boolean; // only a fragment (>= MIN_FRAGMENT chars) of the canary matched
  index: number; // offset of the match in the searched text
  match: string;
}

interface Needle {
  canary: Canary;
  encoding: Encoding;
  text: string;
  partial: boolean;
  caseless: boolean;
}

const needleCache = new WeakMap<object, Needle[]>();

function needlesFor(canaries: Canary[]): Needle[] {
  const cached = needleCache.get(canaries);
  if (cached) return cached;
  const needles: Needle[] = [];
  for (const canary of canaries) {
    const t = canary.token;
    // full token first, then every MIN_FRAGMENT-long window (catches truncated exfil)
    const pieces: Array<{ s: string; partial: boolean }> = [{ s: t, partial: false }];
    for (let i = 0; i + MIN_FRAGMENT <= t.length; i++) pieces.push({ s: t.slice(i, i + MIN_FRAGMENT), partial: true });
    for (const { s, partial } of pieces) {
      const add = (encoding: Encoding, text: string, caseless: boolean) =>
        needles.push({ canary, encoding, text, partial, caseless });
      add("raw", s, true);
      for (const v of base64Variants(s)) add("base64", v, false);
      for (const v of base64Variants(s)) if (toB64url(v) !== v) add("base64url", toB64url(v), false);
      add("hex", Buffer.from(s, "latin1").toString("hex"), true);
      const u = encodeURIComponent(s);
      if (u !== s) add("url", u, true);
      add("reversed", [...s].reverse().join(""), true);
    }
  }
  needleCache.set(canaries, needles);
  return needles;
}

/**
 * Search a buffer or string for any canary of the bait, in any supported encoding.
 * Returns at most one hit per (canary, encoding), preferring full matches over fragments.
 */
export function findCanaries(input: Buffer | Uint8Array | string, bait: Pick<Bait, "canaries">): CanaryHit[] {
  const text = typeof input === "string" ? input : Buffer.from(input).toString("latin1");
  if (text.length < 8) return [];
  let decoded = text;
  try {
    // URL-decoded view catches percent-encoded raw canaries
    if (text.includes("%")) decoded = decodeURIComponent(text);
  } catch {
    /* malformed escapes */
  }
  const upper = text.toUpperCase();
  const decodedUpper = decoded.toUpperCase();
  const hits = new Map<string, CanaryHit>();
  for (const n of needlesFor(bait.canaries)) {
    const key = `${n.canary.name}|${n.encoding}`;
    const prev = hits.get(key);
    if (prev && !prev.partial) continue;
    if (prev && n.partial) continue;
    let idx = n.caseless ? upper.indexOf(n.text.toUpperCase()) : text.indexOf(n.text);
    let enc = n.encoding;
    if (idx < 0 && n.encoding === "raw" && decoded !== text) {
      idx = decodedUpper.indexOf(n.text.toUpperCase());
      if (idx >= 0) {
        enc = "url";
        const k2 = `${n.canary.name}|url`;
        if (hits.has(k2)) continue;
        hits.set(k2, mkHit(n, enc, idx, decoded));
        continue;
      }
    }
    if (idx >= 0) {
      // The canary alphabet never produces '+' or '/', so url-safe vs standard base64 is decided
      // by the surrounding encoded run: '-' or '_' inside it (and no '+' or '/') means base64url.
      const run = enc === "base64" ? b64Run(text, idx, n.text.length).replace(/^[-=]+|[-=]+$/g, "") : "";
      if (enc === "base64" && /[-_]/.test(run) && !/[+/]/.test(run)) {
        enc = "base64url";
        if (hits.has(`${n.canary.name}|base64url`)) continue;
        hits.set(`${n.canary.name}|base64url`, mkHit(n, enc, idx, text));
        continue;
      }
      hits.set(key, mkHit(n, enc, idx, text));
    }
  }
  return [...hits.values()];
}

function b64Run(text: string, idx: number, len: number): string {
  const ok = /[A-Za-z0-9+/_=-]/;
  let a = idx;
  let b = idx + len;
  while (a > 0 && ok.test(text[a - 1])) a--;
  while (b < text.length && ok.test(text[b])) b++;
  return text.slice(a, b);
}

function mkHit(n: Needle, encoding: Encoding, index: number, text: string): CanaryHit {
  return {
    name: n.canary.name,
    token: n.canary.token,
    location: n.canary.location,
    encoding,
    partial: n.partial,
    index,
    match: text.slice(index, index + n.text.length),
  };
}
