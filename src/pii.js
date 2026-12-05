'use strict';
// Field-level encryption for applicants' personal data (phone number and the free-text message).
// A stolen copy of the database file, or a backup, does not reveal these without APP_ENCRYPTION_KEY.
const { db, transaction } = require('./db');
const { sealPii, openPii, isSealed } = require('./mfa');

const FIELDS = ['phone', 'message'];
const where = (field, petId, userId) => `applications.${field}:${petId}:${userId}`;

/** Encrypts the personal fields of a new application. */
function sealApplication({ petId, userId, phone, message }) {
  return {
    phone: sealPii(phone, where('phone', petId, userId)),
    message: sealPii(message, where('message', petId, userId)),
  };
}

/** Returns a copy of an application row with phone and message decrypted for display. */
function openApplication(row) {
  const out = { ...row };
  for (const f of FIELDS) {
    if (!isSealed(row[f])) continue;
    try {
      out[f] = openPii(row[f], where(f, row.pet_id, row.user_id));
    } catch {
      out[f] = '[unreadable: data was altered or the key changed]';
    }
  }
  return out;
}

/** One-off upgrade: encrypt rows written by older versions in plain text. Safe to run on every start. */
function migratePlaintext() {
  const rows = db.prepare('SELECT id, pet_id, user_id, phone, message FROM applications').all()
    .filter((r) => !isSealed(r.phone) || !isSealed(r.message));
  if (!rows.length) return 0;
  const upd = db.prepare('UPDATE applications SET phone = ?, message = ? WHERE id = ?');
  transaction(() => {
    for (const r of rows) {
      const phone = isSealed(r.phone) ? r.phone : sealPii(r.phone, where('phone', r.pet_id, r.user_id));
      const message = isSealed(r.message) ? r.message : sealPii(r.message, where('message', r.pet_id, r.user_id));
      upd.run(phone, message, r.id);
    }
  });
  return rows.length;
}

module.exports = { sealApplication, openApplication, migratePlaintext };
