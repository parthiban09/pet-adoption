'use strict';
// Tamper-evident audit log. Every entry stores an HMAC over its own fields plus the previous
// entry's HMAC, forming a chain. Editing, inserting or deleting any row in the database breaks
// the chain from that point on, and the key lives outside the database (APP_ENCRYPTION_KEY),
// so someone with write access to the database file alone cannot forge a valid chain.
const { db, transaction } = require('./db');
const { auditMac } = require('./mfa');

if (!db.prepare('PRAGMA table_info(audit_log)').all().some((c) => c.name === 'hash')) {
  db.exec('ALTER TABLE audit_log ADD COLUMN hash TEXT');
}

const GENESIS = '0'.repeat(64);
const q = {
  last: db.prepare('SELECT hash FROM audit_log WHERE hash IS NOT NULL ORDER BY id DESC LIMIT 1'),
  insert: db.prepare('INSERT INTO audit_log (user_id, action, detail, ip, created_at) VALUES (?, ?, ?, ?, ?)'),
  setHash: db.prepare('UPDATE audit_log SET hash = ? WHERE id = ?'),
  all: db.prepare('SELECT id, user_id, action, detail, ip, created_at, hash FROM audit_log ORDER BY id'),
  unhashed: db.prepare('SELECT id, user_id, action, detail, ip, created_at FROM audit_log WHERE hash IS NULL ORDER BY id'),
};

const entryMac = (prev, e) =>
  auditMac([prev, e.id, e.user_id ?? '', e.action, e.detail, e.ip ?? '', e.created_at].join('\u001f'));

/** Appends an entry and links it to the chain. Runs synchronously, so entries cannot interleave. */
function record(userId, action, detail, ip) {
  transaction(() => {
    const prev = q.last.get()?.hash ?? GENESIS;
    const createdAt = Date.now();
    const id = Number(q.insert.run(userId, action, detail, ip, createdAt).lastInsertRowid);
    q.setHash.run(entryMac(prev, { id, user_id: userId, action, detail, ip, created_at: createdAt }), id);
  });
}

/** Links rows written before the chain existed (older versions of the app). */
function sealLegacyRows() {
  const rows = q.unhashed.all();
  if (!rows.length) return;
  transaction(() => {
    let prev = q.last.get()?.hash ?? GENESIS;
    for (const r of rows) {
      prev = entryMac(prev, r);
      q.setHash.run(prev, r.id);
    }
  });
}

/** Walks the whole chain. Returns { ok, count, brokenAt } where brokenAt is the first bad entry id. */
function verify() {
  let prev = GENESIS;
  let count = 0;
  let lastId = 0;
  for (const r of q.all.all()) {
    count += 1;
    if (r.id !== lastId + 1 && lastId !== 0) return { ok: false, count, brokenAt: r.id, reason: 'entry missing before this one' };
    if (!r.hash || r.hash !== entryMac(prev, r)) return { ok: false, count, brokenAt: r.id, reason: 'entry altered' };
    prev = r.hash;
    lastId = r.id;
  }
  return { ok: true, count, brokenAt: null };
}

sealLegacyRows();

module.exports = { record, verify };
