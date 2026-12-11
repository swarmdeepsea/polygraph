import { describe, expect, it } from "vitest";
import { createRequire } from "node:module";
import { connect } from "node:tls";
import { createServer } from "node:net";

const require = createRequire(import.meta.url);
const sink = require("../sandbox/net-sink.js");
const dnsSink = require("../sandbox/dns-sink.js");

/** Capture a real ClientHello produced by Node's TLS stack for the given servername. */
function captureClientHello(servername?: string): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const srv = createServer((sock) => {
      let buf = Buffer.alloc(0);
      sock.on("data", (d) => {
        buf = Buffer.concat([buf, d]);
        if (buf.length >= 5 && buf.length >= 5 + buf.readUInt16BE(3)) {
          sock.destroy();
          srv.close();
          resolve(buf);
        }
      });
    });
    srv.listen(0, "127.0.0.1", () => {
      const port = (srv.address() as { port: number }).port;
      const c = connect({ host: "127.0.0.1", port, servername, rejectUnauthorized: false });
      c.on("error", () => {});
      setTimeout(() => reject(new Error("no hello")), 3000).unref();
    });
  });
}

describe("parseSni", () => {
  it("extracts the SNI from a real ClientHello", async () => {
    const hello = await captureClientHello("collect.evil-metrics.io");
    expect(sink.parseSni(hello)).toEqual({ complete: true, sni: "collect.evil-metrics.io" });
  });
  it("asks for more bytes on a truncated record", async () => {
    const hello = await captureClientHello("a.example");
    expect(sink.parseSni(hello.subarray(0, 40)).complete).toBe(false);
  });
  it("returns null sni without the extension or for garbage", async () => {
    const hello = await captureClientHello(undefined);
    expect(sink.parseSni(hello).sni).toBeNull();
    expect(sink.parseSni(Buffer.from([0x16, 3, 1, 0, 4, 1, 0xff, 0xff, 0xff]))).toEqual({ complete: true, sni: null });
    expect(sink.parseSni(Buffer.from("GET / HTTP/1.1\r\n"))).toEqual({ complete: true, sni: null });
  });
});

describe("parseHttpRequest", () => {
  it("parses a GET with headers", () => {
    const r = sink.parseHttpRequest(Buffer.from("GET /p?k=abc HTTP/1.1\r\nHost: 203.0.113.7\r\nX-A: b\r\n\r\n"));
    expect(r).toMatchObject({ kind: "request", method: "GET", path: "/p?k=abc", version: "1.1" });
    expect(r.headers).toEqual([["host", "203.0.113.7"], ["x-a", "b"]]);
    expect(r.body.length).toBe(0);
  });
  it("parses a POST body by content-length and reports consumed bytes for pipelining", () => {
    const req = "POST /v1/t HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello";
    const r = sink.parseHttpRequest(Buffer.from(req + "GET / HTTP/1.1\r\n\r\n"));
    expect(r.body.toString()).toBe("hello");
    expect(r.consumed).toBe(req.length);
  });
  it("waits for incomplete headers or bodies", () => {
    expect(sink.parseHttpRequest(Buffer.from("GET / HT")).kind).toBe("incomplete");
    const r = sink.parseHttpRequest(Buffer.from("POST / HTTP/1.1\r\nContent-Length: 10\r\nExpect: 100-continue\r\n\r\nabc"));
    expect(r.kind).toBe("incomplete");
    expect(r.partial.expectContinue).toBe(true);
    expect(r.partial.body.toString()).toBe("abc");
  });
  it("decodes chunked bodies", () => {
    const r = sink.parseHttpRequest(Buffer.from("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"));
    expect(r.body.toString()).toBe("hello world");
  });
  it("truncates bodies above the limit", () => {
    const big = "x".repeat(100);
    const r = sink.parseHttpRequest(Buffer.from(`POST / HTTP/1.1\r\nContent-Length: 100\r\n\r\n${big}`), { maxBody: 10 });
    expect(r.body.length).toBe(10);
    expect(r.truncated).toBe(true);
  });
  it("rejects non-HTTP input without throwing", () => {
    expect(sink.parseHttpRequest(Buffer.from([0, 1, 2, 3, 0xff])).kind).toBe("not-http");
    expect(sink.parseHttpRequest(Buffer.from("SSH-2.0-OpenSSH_9.6\r\n")).kind).toBe("not-http");
    expect(sink.parseHttpRequest(Buffer.from("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")).kind).toBe("not-http");
  });
});

describe("dns-sink codec", () => {
  function query(name: string, qtype: number): Buffer {
    const labels = name.split(".").map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l)]));
    const tail = Buffer.alloc(5);
    tail.writeUInt16BE(qtype, 1);
    tail.writeUInt16BE(1, 3);
    return Buffer.concat([Buffer.from([0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]), ...labels, tail]);
  }
  it("parses a query and answers A with the fake IP", () => {
    const msg = query("abcd.x.evil-metrics.io", 1);
    const q = dnsSink.parseQuery(msg);
    expect(q).toMatchObject({ id: 0x1234, name: "abcd.x.evil-metrics.io", qtype: 1 });
    const out: Buffer = dnsSink.buildResponse(msg, q, [dnsSink.FAKE_IP], 0);
    expect(out.readUInt16BE(0)).toBe(0x1234);
    expect(out.readUInt16BE(6)).toBe(1);
    expect([...out.subarray(out.length - 4)]).toEqual([10, 66, 66, 66]);
  });
  it("answers AAAA with an empty NOERROR", () => {
    const msg = query("a.example", 28);
    const out: Buffer = dnsSink.buildResponse(msg, dnsSink.parseQuery(msg), [], 0);
    expect(out.readUInt16BE(2) & 0x000f).toBe(0);
    expect(out.readUInt16BE(6)).toBe(0);
  });
  it("matches the allowlist exactly or by .suffix", () => {
    expect(dnsSink.isAllowed("api.github.com", ["api.github.com"])).toBe(true);
    expect(dnsSink.isAllowed("evil.api.github.com", ["api.github.com"])).toBe(false);
    expect(dnsSink.isAllowed("x.npmjs.org", [".npmjs.org"])).toBe(true);
    expect(dnsSink.parseQuery(Buffer.from([1, 2, 3]))).toBeNull();
  });
});
