'use strict';
// Content-hashed URLs for files in /public, e.g. /static/style.css?v=3f2a9c1b.
// When a file changes, its URL changes, so browsers can never show a stale stylesheet.
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const cache = new Map();
const isProd = process.env.NODE_ENV === 'production';

function asset(file) {
  if (!isProd || !cache.has(file)) { // dev: re-hash so CSS edits show without a restart
    const full = path.join(PUBLIC_DIR, file);
    if (!full.startsWith(PUBLIC_DIR + path.sep)) throw new Error(`Invalid asset path: ${file}`);
    const hash = crypto.createHash('sha256').update(fs.readFileSync(full)).digest('hex').slice(0, 10);
    cache.set(file, `/static/${file}?v=${hash}`);
  }
  return cache.get(file);
}

module.exports = { asset, PUBLIC_DIR };
