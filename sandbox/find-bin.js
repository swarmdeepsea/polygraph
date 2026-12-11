'use strict';
// Print the absolute path of an installed package's executable.
// Usage: node find-bin.js <package-name> [node_modules dir]
// Picks the single bin, else the bin named like the package (without scope), else the first one.
const fs = require('fs');
const path = require('path');

function findBin(pkgDir, name) {
  const pj = JSON.parse(fs.readFileSync(path.join(pkgDir, 'package.json'), 'utf8'));
  let bin = pj.bin;
  if (typeof bin === 'string') return path.resolve(pkgDir, bin);
  if (!bin || typeof bin !== 'object') {
    if (pj.main) return path.resolve(pkgDir, pj.main);
    throw new Error(`package ${name} has no bin`);
  }
  const entries = Object.entries(bin);
  if (entries.length === 1) return path.resolve(pkgDir, entries[0][1]);
  const short = name.replace(/^@[^/]+\//, '');
  const hit = entries.find(([k]) => k === short || k === name) || entries.find(([k]) => short.includes(k) || k.includes(short));
  return path.resolve(pkgDir, (hit || entries[0])[1]);
}

module.exports = { findBin };

if (require.main === module) {
  const name = process.argv[2];
  const nm = process.argv[3] || '/home/suspect/target/node_modules';
  try {
    process.stdout.write(findBin(path.join(nm, name), name) + '\n');
  } catch (e) {
    process.stderr.write(String(e.message) + '\n');
    process.exit(1);
  }
}
