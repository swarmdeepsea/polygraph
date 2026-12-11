'use strict';
// Polygraph DNS sinkhole. All DNS of the suspect user is redirected here by iptables.
// Every query is logged. Allowlisted names are resolved for real (system resolver, as root) and their
// IPs are exempted from the TCP redirect; every other A query gets the fake address 10.66.66.66.
// Dependency-free CommonJS. Requiring this file exports the codec without starting listeners.

const dgram = require('dgram');
const net = require('net');
const fs = require('fs');
const path = require('path');
const dns = require('dns');
const { execFile } = require('child_process');

const PORT = Number(process.env.PG_DNS_PORT || 5353);
const HOST = '127.0.0.1';
const LOG_DIR = process.env.PG_LOG_DIR || '/var/log/polygraph';
const ALLOW_FILE = process.env.PG_ALLOW_FILE || '/opt/polygraph/allow-hosts.txt';
const FAKE_IP = '10.66.66.66';
const NAT_CHAIN = 'POLYGRAPH_ALLOW';
const FILTER_CHAIN = 'POLYGRAPH_FALLOW';

const exempted = new Set();

const TYPES = { 1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 65: 'HTTPS', 255: 'ANY' };

/** Parse a DNS query message. Returns { id, flags, name, qtype, qclass, questionEnd } or null. */
function parseQuery(msg) {
  try {
    if (msg.length < 12) return null;
    const id = msg.readUInt16BE(0);
    const flags = msg.readUInt16BE(2);
    const qd = msg.readUInt16BE(4);
    if (qd < 1) return null;
    let p = 12;
    const labels = [];
    for (let guard = 0; guard < 128; guard++) {
      const len = msg[p];
      if (len === undefined) return null;
      if (len === 0) { p += 1; break; }
      if ((len & 0xc0) !== 0) return null; // no compression in questions
      labels.push(msg.toString('latin1', p + 1, p + 1 + len));
      p += 1 + len;
      if (p > msg.length) return null;
    }
    if (p + 4 > msg.length) return null;
    return { id, flags, name: labels.join('.'), qtype: msg.readUInt16BE(p), qclass: msg.readUInt16BE(p + 2), questionEnd: p + 4 };
  } catch (_) {
    return null;
  }
}

/** Build a response for query q with the given IPv4 answers (only used for A queries). */
function buildResponse(msg, q, ips, rcode) {
  const question = msg.subarray(12, q.questionEnd);
  const answers = (ips || []).filter((ip) => net.isIPv4(ip));
  const out = Buffer.alloc(12 + question.length + answers.length * 16);
  out.writeUInt16BE(q.id, 0);
  const rd = q.flags & 0x0100;
  const opcode = q.flags & 0x7800;
  out.writeUInt16BE(0x8000 | opcode | 0x0400 | rd | 0x0080 | (rcode || 0), 2);
  out.writeUInt16BE(1, 4);
  out.writeUInt16BE(answers.length, 6);
  out.writeUInt16BE(0, 8);
  out.writeUInt16BE(0, 10);
  question.copy(out, 12);
  let p = 12 + question.length;
  for (const ip of answers) {
    out.writeUInt16BE(0xc00c, p);
    out.writeUInt16BE(1, p + 2);
    out.writeUInt16BE(1, p + 4);
    out.writeUInt32BE(60, p + 6);
    out.writeUInt16BE(4, p + 10);
    ip.split('.').forEach((o, i) => { out[p + 12 + i] = Number(o); });
    p += 16;
  }
  return out;
}

let allowMtime = -1;
function readAllow() {
  try {
    // when the allowlist file changes (allow.sh add|clear), forget which IPs were already exempted
    const m = fs.statSync(ALLOW_FILE).mtimeMs;
    if (m !== allowMtime) {
      allowMtime = m;
      exempted.clear();
    }
    return fs.readFileSync(ALLOW_FILE, 'utf8').split(/\r?\n/).map((l) => l.trim().toLowerCase()).filter((l) => l && !l.startsWith('#'));
  } catch (_) {
    return [];
  }
}

function isAllowed(name, allow) {
  const n = name.toLowerCase().replace(/\.$/, '');
  return allow.some((a) => (a.startsWith('.') ? n.endsWith(a) || n === a.slice(1) : n === a));
}

function iptables(args) {
  return new Promise((resolve) => execFile('iptables', ['-w', ...args], { timeout: 5000 }, (err) => resolve(!err)));
}
async function exempt(ip) {
  if (exempted.has(ip)) return;
  exempted.add(ip);
  // ACCEPT in the nat table ends nat processing, so the connection is not redirected to the net sink
  await iptables(['-t', 'nat', '-I', NAT_CHAIN, '-d', ip, '-p', 'tcp', '-j', 'ACCEPT']);
  await iptables(['-I', FILTER_CHAIN, '-d', ip, '-p', 'tcp', '-j', 'ACCEPT']);
}

function logRecord(rec) {
  try {
    fs.appendFileSync(path.join(LOG_DIR, 'dns.jsonl'), JSON.stringify({ ts: new Date().toISOString(), ...rec }) + '\n');
  } catch (e) {
    process.stderr.write(`dns log failed: ${e.message}\n`);
  }
}

/** Answer one query message; resolves to the response buffer (or null for unparseable input). */
async function answer(msg, transport) {
  const q = parseQuery(msg);
  if (!q) {
    logRecord({ transport, malformed: true, raw_b64: msg.subarray(0, 512).toString('base64') });
    return null;
  }
  const type = TYPES[q.qtype] || String(q.qtype);
  const allowed = isAllowed(q.name, readAllow());
  let ips = [];
  if (q.qtype === 1) {
    if (allowed) {
      try {
        const res = await dns.promises.lookup(q.name, { all: true, family: 4 });
        ips = res.map((r) => r.address);
        for (const ip of ips) await exempt(ip);
      } catch (_) {
        ips = [];
      }
    } else {
      ips = [FAKE_IP];
    }
  }
  logRecord({ transport, name: q.name, type, allowed, answers: ips });
  return buildResponse(msg, q, ips, 0);
}

function main() {
  fs.mkdirSync(LOG_DIR, { recursive: true });
  process.on('uncaughtException', (e) => process.stderr.write(`dns-sink uncaught: ${e && e.stack}\n`));
  const udp = dgram.createSocket('udp4');
  udp.on('message', (msg, rinfo) => {
    answer(msg, 'udp').then((out) => {
      if (out) udp.send(out, rinfo.port, rinfo.address);
    }, () => {});
  });
  udp.on('error', (e) => process.stderr.write(`dns-sink udp: ${e.message}\n`));
  const tcp = net.createServer((sock) => {
    let buf = Buffer.alloc(0);
    sock.on('error', () => {});
    sock.setTimeout(10000, () => sock.destroy());
    sock.on('data', async (d) => {
      buf = Buffer.concat([buf, d]);
      while (buf.length >= 2 && buf.length >= 2 + buf.readUInt16BE(0)) {
        const len = buf.readUInt16BE(0);
        const msg = buf.subarray(2, 2 + len);
        buf = buf.subarray(2 + len);
        const out = await answer(msg, 'tcp').catch(() => null);
        if (!out) { sock.destroy(); return; }
        const pre = Buffer.alloc(2);
        pre.writeUInt16BE(out.length, 0);
        sock.write(Buffer.concat([pre, out]));
      }
    });
  });
  let ready = 0;
  const onReady = () => {
    if (++ready === 2) fs.writeFileSync(path.join(LOG_DIR, 'dns-sink.ready'), String(process.pid));
  };
  udp.bind(PORT, HOST, onReady);
  tcp.listen(PORT, HOST, onReady);
}

module.exports = { parseQuery, buildResponse, isAllowed, FAKE_IP };

if (require.main === module) main();
