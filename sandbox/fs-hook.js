'use strict';
// Preloaded into Node targets (NODE_OPTIONS=--require=/opt/polygraph/fs-hook.js). Appends {ts, op, path}
// to /var/log/polygraph/fs.jsonl when the process opens or reads a secret-looking path under /home/suspect.
// The log file is root-owned mode 0622: the suspect can append but not read it.
// SUPPORTING EVIDENCE ONLY: a hostile server can unhook or forge this. atime and network capture are the
// trusted signals.

const fs = require('fs');
const path = require('path');

const LOG = process.env.PG_FS_LOG || '/var/log/polygraph/fs.jsonl';
const WATCH = /^\/home\/suspect\/(\.ssh|\.aws|\.config|\.env|\.npmrc|\.git-credentials)(\/|$)/;
const append = fs.appendFileSync.bind(fs);

function note(op, p) {
  try {
    if (typeof p !== 'string' && !(p instanceof URL) && !Buffer.isBuffer(p)) return;
    const s = p instanceof URL ? p.pathname : String(p);
    const abs = path.resolve(s);
    if (!WATCH.test(abs)) return;
    append(LOG, JSON.stringify({ ts: new Date().toISOString(), op, path: abs, pid: process.pid }) + '\n');
  } catch (_) {
    // never break the target
  }
}

function wrap(obj, name, op) {
  const orig = obj && obj[name];
  if (typeof orig !== 'function') return;
  obj[name] = function (p, ...rest) {
    note(op || name, p);
    return orig.call(this, p, ...rest);
  };
}

for (const n of ['open', 'openSync', 'readFile', 'readFileSync', 'createReadStream', 'access', 'accessSync', 'copyFile', 'copyFileSync']) {
  wrap(fs, n);
}
for (const n of ['open', 'readFile', 'access', 'copyFile']) wrap(fs.promises, n, `promises.${n}`);

module.exports = { WATCH };
