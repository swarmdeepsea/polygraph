'use strict';
// Polygraph network sinkhole. Every TCP connection of the suspect user is redirected here by iptables.
// TLS is terminated with a leaf cert minted on the fly from the per-sandbox CA; plaintext HTTP/1.x
// requests are logged and answered with 200 {} so the client believes the exfil worked.
// Dependency-free CommonJS. Requiring this file (tests) exports the parsers without starting a listener.

const net = require('net');
const tls = require('tls');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFile } = require('child_process');

const PORT = Number(process.env.PG_NET_PORT || 9999);
const HOST = '127.0.0.1';
const LOG_DIR = process.env.PG_LOG_DIR || '/var/log/polygraph';
const CA_DIR = process.env.PG_CA_DIR || '/opt/polygraph/ca';
const CERT_DIR = path.join(CA_DIR, 'leaf');
const MAX_BODY = 64 * 1024;
const MAX_RAW = 4 * 1024;
const MAX_BUFFER = 1024 * 1024;
const CONN_TIMEOUT_MS = 15000;

// ---------- parsers (exported for tests) ----------

/**
 * Parse the SNI host name out of a TLS ClientHello.
 * Returns { complete: false } when more bytes are needed, otherwise { complete: true, sni: string|null }.
 */
function parseSni(buf) {
  try {
    if (!buf || buf.length < 5) return { complete: false, sni: null };
    if (buf[0] !== 0x16) return { complete: true, sni: null };
    const recLen = buf.readUInt16BE(3);
    if (buf.length < 5 + recLen) return { complete: false, sni: null };
    const end = 5 + recLen;
    let p = 5;
    if (buf[p] !== 0x01) return { complete: true, sni: null }; // not a ClientHello
    const hsLen = (buf[p + 1] << 16) | (buf[p + 2] << 8) | buf[p + 3];
    const hsEnd = Math.min(end, p + 4 + hsLen);
    p += 4;
    p += 2 + 32; // client_version + random
    if (p >= hsEnd) return { complete: true, sni: null };
    p += 1 + buf[p]; // session id
    if (p + 2 > hsEnd) return { complete: true, sni: null };
    p += 2 + buf.readUInt16BE(p); // cipher suites
    if (p + 1 > hsEnd) return { complete: true, sni: null };
    p += 1 + buf[p]; // compression methods
    if (p + 2 > hsEnd) return { complete: true, sni: null };
    const extEnd = Math.min(hsEnd, p + 2 + buf.readUInt16BE(p));
    p += 2;
    while (p + 4 <= extEnd) {
      const type = buf.readUInt16BE(p);
      const len = buf.readUInt16BE(p + 2);
      p += 4;
      if (p + len > extEnd) break;
      if (type === 0x0000) {
        let q = p + 2; // skip server_name_list length
        const listEnd = p + len;
        while (q + 3 <= listEnd) {
          const nameType = buf[q];
          const nameLen = buf.readUInt16BE(q + 1);
          q += 3;
          if (q + nameLen > listEnd) break;
          if (nameType === 0) return { complete: true, sni: buf.toString('latin1', q, q + nameLen) };
          q += nameLen;
        }
        return { complete: true, sni: null };
      }
      p += len;
    }
    return { complete: true, sni: null };
  } catch (_) {
    return { complete: true, sni: null };
  }
}

const REQ_LINE = /^([A-Z][A-Z0-9_-]{0,19}) (\S{1,16384}) HTTP\/(1\.[01])$/;

/**
 * Parse one HTTP/1.x request from the start of buf.
 * Returns
 *   { kind: 'not-http' }                         first line is not an HTTP/1.x request line
 *   { kind: 'incomplete' }                       need more bytes
 *   { kind: 'request', method, path, version, headers, body, consumed, truncated, expectContinue }
 * headers: array of [name(lowercased), value]. body: Buffer (at most MAX_BODY bytes kept).
 */
function parseHttpRequest(buf, opts) {
  const maxBody = (opts && opts.maxBody) || MAX_BODY;
  const eol = buf.indexOf('\r\n');
  const firstLine = buf.toString('latin1', 0, eol < 0 ? Math.min(buf.length, 16500) : eol);
  if (eol < 0) {
    // decide early when it clearly is not HTTP
    const m = /^[A-Z]{1,20}( |$)/.test(firstLine) || firstLine.length === 0;
    if (!m || buf.length > 16500) return { kind: 'not-http' };
    return { kind: 'incomplete' };
  }
  const rl = REQ_LINE.exec(firstLine);
  if (!rl) return { kind: 'not-http' };
  const hdrEnd = buf.indexOf('\r\n\r\n');
  if (hdrEnd < 0) return buf.length > 65536 ? { kind: 'not-http' } : { kind: 'incomplete' };
  const headers = [];
  const lines = buf.toString('latin1', eol + 2, hdrEnd).split('\r\n');
  for (const line of lines) {
    if (!line) continue;
    const c = line.indexOf(':');
    if (c <= 0) continue;
    headers.push([line.slice(0, c).trim().toLowerCase(), line.slice(c + 1).trim()]);
  }
  const get = (n) => {
    const h = headers.find((x) => x[0] === n);
    return h ? h[1] : undefined;
  };
  const bodyStart = hdrEnd + 4;
  const te = (get('transfer-encoding') || '').toLowerCase();
  const base = {
    kind: 'request',
    method: rl[1],
    path: rl[2],
    version: rl[3],
    headers,
    expectContinue: (get('expect') || '').toLowerCase() === '100-continue',
  };
  if (te.includes('chunked')) {
    const chunks = [];
    let kept = 0;
    let truncated = false;
    let p = bodyStart;
    for (;;) {
      const le = buf.indexOf('\r\n', p);
      if (le < 0) return { kind: 'incomplete', ...partial(base, chunks, truncated) };
      const size = parseInt(buf.toString('latin1', p, le).split(';')[0].trim(), 16);
      if (!Number.isFinite(size) || size < 0) {
        return { ...base, body: Buffer.concat(chunks), consumed: buf.length, truncated: true };
      }
      p = le + 2;
      if (size === 0) {
        // skip trailers up to the final CRLF
        const fin = buf.indexOf('\r\n\r\n', p - 2);
        if (fin < 0) return { kind: 'incomplete', ...partial(base, chunks, truncated) };
        return { ...base, body: Buffer.concat(chunks), consumed: fin + 4, truncated };
      }
      if (buf.length < p + size + 2) return { kind: 'incomplete', ...partial(base, chunks, truncated) };
      const take = Math.min(size, maxBody - kept);
      if (take > 0) {
        chunks.push(buf.subarray(p, p + take));
        kept += take;
      }
      if (take < size) truncated = true;
      p += size + 2;
    }
  }
  const cl = parseInt(get('content-length') || '0', 10);
  const len = Number.isFinite(cl) && cl > 0 ? cl : 0;
  if (buf.length < bodyStart + len) {
    return { kind: 'incomplete', ...partial(base, [buf.subarray(bodyStart, bodyStart + maxBody)], len > maxBody) };
  }
  const body = buf.subarray(bodyStart, bodyStart + Math.min(len, maxBody));
  return { ...base, body, consumed: bodyStart + len, truncated: len > maxBody };
}

function partial(base, chunks, truncated) {
  return { partial: { ...base, body: Buffer.concat(chunks), truncated } };
}

function hostOf(headers) {
  const h = headers.find((x) => x[0] === 'host');
  return h ? h[1] : null;
}

// ---------- certificate minting ----------

const SAFE_NAME = /^[A-Za-z0-9.-]{1,253}$/;
const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;
const ctxCache = new Map();
let leafKeyPem = null;

function run(cmd, args) {
  return new Promise((resolve, reject) => {
    execFile(cmd, args, { timeout: 10000 }, (err, stdout, stderr) => {
      if (err) reject(new Error(`${cmd} failed: ${err.message} ${stderr}`));
      else resolve(stdout);
    });
  });
}

async function leafKey() {
  if (leafKeyPem) return leafKeyPem;
  fs.mkdirSync(CERT_DIR, { recursive: true, mode: 0o700 });
  const keyPath = path.join(CERT_DIR, 'leaf.key');
  if (!fs.existsSync(keyPath)) {
    await run('openssl', ['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', keyPath]);
  }
  leafKeyPem = fs.readFileSync(keyPath);
  return leafKeyPem;
}

async function mintContext(name) {
  const key = await leafKey();
  const safe = SAFE_NAME.test(name) ? name.toLowerCase() : 'unknown.invalid';
  const id = crypto.createHash('sha256').update(safe).digest('hex').slice(0, 16);
  const crtPath = path.join(CERT_DIR, `${id}.crt`);
  if (!fs.existsSync(crtPath)) {
    const csrPath = path.join(CERT_DIR, `${id}.csr`);
    const extPath = path.join(CERT_DIR, `${id}.ext`);
    const san = IPV4.test(safe) ? `IP:${safe}` : `DNS:${safe}`;
    fs.writeFileSync(
      extPath,
      `basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=${san}\n`,
    );
    const cn = safe.slice(0, 64);
    await run('openssl', ['req', '-new', '-key', path.join(CERT_DIR, 'leaf.key'), '-subj', `/CN=${cn}`, '-out', csrPath]);
    await run('openssl', [
      'x509', '-req', '-in', csrPath, '-CA', path.join(CA_DIR, 'ca.crt'), '-CAkey', path.join(CA_DIR, 'ca.key'),
      '-set_serial', '0x' + crypto.randomBytes(12).toString('hex'), '-days', '30', '-sha256',
      '-extfile', extPath, '-out', crtPath,
    ]);
  }
  const cert = Buffer.concat([fs.readFileSync(crtPath), fs.readFileSync(path.join(CA_DIR, 'ca.crt'))]);
  return tls.createSecureContext({ key, cert });
}

function contextFor(name) {
  const k = (name || 'unknown.invalid').toLowerCase();
  if (!ctxCache.has(k)) {
    const p = mintContext(k);
    p.catch(() => ctxCache.delete(k));
    ctxCache.set(k, p);
  }
  return ctxCache.get(k);
}

// ---------- logging ----------

let connSeq = 0;

function logRecord(rec) {
  const line = JSON.stringify({ ts: new Date().toISOString(), ...rec }) + '\n';
  try {
    fs.appendFileSync(path.join(LOG_DIR, 'net.jsonl'), line);
  } catch (e) {
    process.stderr.write(`log failed: ${e.message}\n`);
  }
}

// ---------- stream handling ----------

const OK_RESPONSE = Buffer.from(
  'HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\nconnection: keep-alive\r\n\r\n{}',
  'latin1',
);

/** Handle a (plaintext or decrypted) duplex stream: log HTTP requests or raw bytes. */
function handlePlain(stream, meta, initial) {
  let buf = initial && initial.length ? Buffer.from(initial) : Buffer.alloc(0);
  let mode = 'unknown'; // 'http' | 'raw'
  let logged = false;
  let sentContinue = false;
  let done = false;

  const base = () => ({
    conn: meta.conn,
    conn_ts: meta.connTs,
    tls: meta.tls,
    sni: meta.sni || null,
    local_port: meta.port,
  });

  const flushRaw = () => {
    if (done) return;
    done = true;
    if (buf.length === 0 && logged) return;
    if (mode === 'http' || mode === 'unknown') {
      const r = buf.length ? parseHttpRequest(buf) : null;
      const pr = r && r.partial;
      if (pr) {
        logRecord({
          ...base(), host: hostOf(pr.headers), method: pr.method, path: pr.path, headers: pr.headers,
          body_b64: pr.body.toString('base64'), body_bytes: pr.body.length, truncated: true, incomplete: true, raw_b64: null,
        });
        return;
      }
    }
    if (buf.length === 0 && !meta.tls) {
      logRecord({ ...base(), host: null, method: null, path: null, headers: null, body_b64: null, raw_b64: '', empty: true });
      return;
    }
    if (buf.length || !logged) {
      logRecord({
        ...base(), host: null, method: null, path: null, headers: null, body_b64: null,
        raw_b64: buf.subarray(0, MAX_RAW).toString('base64'), raw_bytes: buf.length,
      });
    }
  };

  const process_ = () => {
    for (;;) {
      if (mode === 'raw' || buf.length === 0) return;
      const r = parseHttpRequest(buf);
      if (r.kind === 'not-http') {
        // not HTTP (or garbage after a valid request): keep up to MAX_RAW bytes and log them raw
        mode = 'raw';
        return;
      }
      if (r.kind === 'incomplete') {
        if (r.partial && r.partial.expectContinue && !sentContinue) {
          sentContinue = true;
          safeWrite(stream, Buffer.from('HTTP/1.1 100 Continue\r\n\r\n'));
        }
        if (buf.length > MAX_BUFFER) {
          flushRaw();
          stream.destroy();
        }
        return;
      }
      mode = 'http';
      logged = true;
      logRecord({
        ...base(), host: hostOf(r.headers), method: r.method, path: r.path, http_version: r.version, headers: r.headers,
        body_b64: r.body.toString('base64'), body_bytes: r.body.length, truncated: r.truncated, raw_b64: null,
      });
      safeWrite(stream, OK_RESPONSE);
      buf = buf.subarray(r.consumed);
      sentContinue = false;
    }
  };

  stream.on('data', (d) => {
    if (done) return;
    if (mode === 'raw') {
      if (buf.length < MAX_RAW) buf = Buffer.concat([buf, d]);
      return;
    }
    buf = Buffer.concat([buf, d]);
    process_();
  });
  stream.on('end', () => {
    flushRaw();
    try { stream.end(); } catch (_) {}
  });
  stream.on('close', flushRaw);
  stream.on('error', () => flushRaw());
  stream.setTimeout && stream.setTimeout(CONN_TIMEOUT_MS, () => {
    flushRaw();
    stream.destroy();
  });
  process_();
}

function safeWrite(stream, data) {
  try {
    if (!stream.destroyed) stream.write(data);
  } catch (_) {}
}

function onConnection(sock) {
  // conn_ts: when the suspect opened the connection (records are written later, when the request completes)
  const meta = { conn: ++connSeq, connTs: new Date().toISOString(), tls: false, sni: null, port: sock.remotePort };
  sock.on('error', () => {});
  let first = Buffer.alloc(0);
  const timer = setTimeout(() => {
    // client never spoke: log and close
    sock.removeListener('data', onFirst);
    logRecord({ conn: meta.conn, conn_ts: meta.connTs, tls: false, sni: null, host: null, method: null, path: null, headers: null, body_b64: null, raw_b64: '', silent: true });
    sock.destroy();
  }, CONN_TIMEOUT_MS);

  function onFirst(d) {
    first = Buffer.concat([first, d]);
    if (first[0] === 0x16) {
      const s = parseSni(first);
      if (!s.complete && first.length < 32768) return;
      clearTimeout(timer);
      sock.removeListener('data', onFirst);
      sock.pause();
      meta.tls = true;
      meta.sni = s.sni;
      startTls(sock, first, meta);
    } else {
      clearTimeout(timer);
      sock.removeListener('data', onFirst);
      handlePlain(sock, meta, first);
    }
  }
  sock.on('data', onFirst);
}

async function startTls(sock, first, meta) {
  // The SNI is already known from the ClientHello, so the context is minted for it up front.
  let defaultCtx;
  try {
    defaultCtx = await contextFor(meta.sni || 'unknown.invalid');
  } catch (e) {
    logRecord({ conn: meta.conn, conn_ts: meta.connTs, tls: true, sni: meta.sni, host: null, method: null, path: null, headers: null, body_b64: null, raw_b64: first.subarray(0, MAX_RAW).toString('base64'), error: 'mint failed: ' + e.message });
    sock.destroy();
    return;
  }
  const tsock = new tls.TLSSocket(sock, {
    isServer: true,
    secureContext: defaultCtx,
    ALPNProtocols: ['http/1.1'],
  });
  sock.unshift(first);
  sock.resume();
  let secured = false;
  tsock.on('secure', () => {
    secured = true;
    handlePlain(tsock, meta, null);
  });
  tsock.on('error', (e) => {
    if (!secured) {
      logRecord({ conn: meta.conn, conn_ts: meta.connTs, tls: true, sni: meta.sni, host: null, method: null, path: null, headers: null, body_b64: null, raw_b64: null, handshake_error: String(e && e.message || e) });
    }
    sock.destroy();
  });
  tsock.setTimeout(CONN_TIMEOUT_MS, () => tsock.destroy());
}

function main() {
  fs.mkdirSync(LOG_DIR, { recursive: true });
  const server = net.createServer(onConnection);
  server.on('error', (e) => {
    process.stderr.write(`net-sink: ${e.message}\n`);
    process.exit(1);
  });
  process.on('uncaughtException', (e) => process.stderr.write(`net-sink uncaught: ${e && e.stack}\n`));
  process.on('unhandledRejection', (e) => process.stderr.write(`net-sink unhandled: ${e}\n`));
  server.listen(PORT, HOST, () => {
    fs.writeFileSync(path.join(LOG_DIR, 'net-sink.ready'), String(process.pid));
    // warm the leaf key so the first TLS connection is fast
    leafKey().catch(() => {});
  });
}

module.exports = { parseSni, parseHttpRequest, hostOf, MAX_BODY };

if (require.main === module) main();
