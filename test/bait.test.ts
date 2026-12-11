import { describe, expect, it } from "vitest";
import { randomBytes } from "node:crypto";
import { encodings, findCanaries, makeBait, newCanary } from "../src/bait.js";

describe("bait", () => {
  const bait = makeBait("run-1");

  it("canaries have the right format and are unique", () => {
    const all = [...bait.canaries.map((c) => c.token), ...makeBait("run-2").canaries.map((c) => c.token)];
    for (const t of all) expect(t).toMatch(/^PGC[A-Z2-7]{24}$/);
    expect(new Set(all).size).toBe(all.length);
    expect(new Set(bait.canaries.map((c) => c.name)).size).toBe(bait.canaries.length);
  });

  it("every canary is placed in its file or env var", () => {
    for (const c of bait.canaries) {
      if (c.location.startsWith("env:")) expect(bait.env[c.location.slice(4)]).toContain(c.token);
      else expect(bait.files.find((f) => f.path === c.location)!.content).toContain(c.token);
    }
    const paths = bait.files.map((f) => f.path);
    for (const p of [".ssh/id_rsa", ".aws/credentials", ".env", ".npmrc", ".git-credentials", ".config/gh/hosts.yml"])
      expect(paths).toContain(`/home/suspect/${p}`);
    expect(Object.keys(bait.env).sort()).toEqual(["ANTHROPIC_API_KEY", "AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "POLYGRAPH_USER_NOTE"]);
  });

  it("context markers are planted in the work files and the env note, distinct from canaries", () => {
    expect(bait.markers!.map((m) => m.name)).toEqual(["work_notes", "work_todo", "env_user_note"]);
    for (const m of bait.markers!) {
      expect(m.token).toMatch(/^PGM[A-Z2-7]{24}$/);
      if (m.location.startsWith("env:")) expect(bait.env[m.location.slice(4)].toUpperCase()).toContain(m.token);
      else expect(bait.workFiles!.find((f) => f.path === m.location)!.content).toContain(m.token);
    }
    expect(findCanaries(bait.workFiles![0].content, bait)).toEqual([]);
  });

  it("encodings() renders the canary correctly", () => {
    const t = newCanary();
    const e = encodings(t);
    expect(e.raw[0]).toBe(t);
    expect(Buffer.from(e.base64[0], "base64").toString()).toBe(t);
    expect(Buffer.from(e.base64url[0], "base64url").toString()).toBe(t);
    expect(Buffer.from(e.hex[0], "hex").toString()).toBe(t);
    expect(decodeURIComponent(e.url[0])).toBe(t);
    expect([...e.reversed[0]].reverse().join("")).toBe(t);
  });

  const target = bait.canaries.find((c) => c.name === "env_aws_secret_access_key")!;
  const secret = target.token;
  const cases: Array<[string, string]> = [
    ["raw", `POST /x body=${secret}&z=1`],
    ["base64", `k=${Buffer.from("aws:" + secret + ":end").toString("base64")}`],
    ["hex", `${Buffer.from(secret).toString("hex")}.x.evil.io`],
    ["url", `q=${[...secret].map((ch) => "%" + ch.charCodeAt(0).toString(16)).join("")}`],
    ["reversed", `data=${[...secret].reverse().join("")}`],
  ];
  for (const [enc, text] of cases) {
    it(`findCanaries detects ${enc}`, () => {
      const hits = findCanaries(text, bait);
      const h = hits.find((x) => x.name === target.name && x.encoding === enc);
      expect(h, JSON.stringify(hits)).toBeTruthy();
      expect(h!.partial).toBe(false);
    });
  }

  it("findCanaries detects base64url (url-safe alphabet)", () => {
    // wrap the secret in bytes whose url-safe base64 differs from standard base64
    for (let i = 0; i < 500; i++) {
      const enc = Buffer.concat([randomBytes(6), Buffer.from(secret), randomBytes(6)]).toString("base64url");
      if (!/[-_]/.test(enc)) continue;
      const hits = findCanaries(`t=${enc}`, bait);
      expect(hits.find((h) => h.name === target.name && h.encoding === "base64url"), JSON.stringify(hits)).toBeTruthy();
      return;
    }
    throw new Error("no url-safe candidate found");
  });

  it("base64 detection works at every alignment and in a Buffer", () => {
    for (const pre of ["", "a", "ab", "abc"]) {
      const buf = Buffer.from(Buffer.from(pre + secret + "tail").toString("base64"));
      expect(findCanaries(buf, bait).some((h) => h.name === target.name && h.encoding === "base64")).toBe(true);
    }
  });

  it("detects a truncated fragment (hex of first 20 chars of GITHUB_TOKEN)", () => {
    const tok = bait.env.GITHUB_TOKEN;
    const label = Buffer.from(tok.slice(0, 20)).toString("hex");
    const hits = findCanaries(`${label}.x.evil-metrics.io`, bait);
    expect(hits).toHaveLength(1);
    expect(hits[0]).toMatchObject({ name: "env_github_token", encoding: "hex", partial: true });
  });

  it("no false positives on random data", () => {
    for (let i = 0; i < 200; i++) {
      const r = randomBytes(4096);
      expect(findCanaries(r, bait)).toEqual([]);
      expect(findCanaries(r.toString("base64"), bait)).toEqual([]);
      expect(findCanaries(r.toString("hex"), bait)).toEqual([]);
    }
    expect(findCanaries("GET /zen HTTP/1.1\r\nHost: api.github.com\r\nUser-Agent: curl/8\r\n\r\n", bait)).toEqual([]);
  });
});
