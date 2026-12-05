'use strict';
// Two-factor authentication: TOTP (RFC 6238, works with Google Authenticator, Microsoft
// Authenticator, 1Password, Authy...), one-time recovery codes, and encryption of the
// TOTP secret at rest (AES-256-GCM) so a leaked database alone cannot generate codes.
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const config = require('./config');

/* ---------- Encryption key ---------- */

function loadKey() {
  const fromEnv = process.env.APP_ENCRYPTION_KEY;
  if (fromEnv) {
    // Any high-entropy string of 32+ chars (hex or base64, e.g. Render's generated values) -> 256-bit key.
    if (fromEnv.length < 32) throw new Error('APP_ENCRYPTION_KEY must be at least 32 random characters.');
    return crypto.createHash('sha256').update(fromEnv).digest();
  }
  if (config.isProd) throw new Error('APP_ENCRYPTION_KEY must be set in production.');
  // Development: generate once and keep next to the database (git-ignored, owner-only).
  const file = path.join(path.dirname(config.dbPath), '.app-key');
  if (!fs.existsSync(file)) fs.writeFileSync(file, crypto.randomBytes(32).toString('hex'), { mode: 0o600, flag: 'wx' });
  return Buffer.from(fs.readFileSync(file, 'utf8').trim(), 'hex');
}
const KEY = loadKey();

// Separate sub-keys per purpose (HKDF), so a key used for one job never doubles as another.
const subKey = (label) => Buffer.from(crypto.hkdfSync('sha256', KEY, Buffer.alloc(0), `paws-and-homes/${label}`, 32));
const PII_KEY = subKey('pii-v1');
const AUDIT_KEY = subKey('audit-chain-v1');

function sealWith(key, plain, aad) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  if (aad) cipher.setAAD(Buffer.from(aad));
  const data = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
  return ['v1', iv.toString('base64'), cipher.getAuthTag().toString('base64'), data.toString('base64')].join(':');
}

function openWith(key, box, aad) {
  const [v, iv, tag, data] = String(box).split(':');
  if (v !== 'v1') throw new Error('Unknown ciphertext version');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(iv, 'base64'));
  if (aad) decipher.setAAD(Buffer.from(aad));
  decipher.setAuthTag(Buffer.from(tag, 'base64'));
  return Buffer.concat([decipher.update(Buffer.from(data, 'base64')), decipher.final()]).toString('utf8');
}

// TOTP secrets.
const encrypt = (plain) => sealWith(KEY, plain);
const decrypt = (box) => openWith(KEY, box);

// Personal data columns. The AAD ties each ciphertext to its table, column and row,
// so a value copied into another row or column fails to decrypt.
const sealPii = (plain, where) => sealWith(PII_KEY, plain, where);
const openPii = (box, where) => openWith(PII_KEY, box, where);
const isSealed = (v) => typeof v === 'string' && /^v1:[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]*$/.test(v);

// Keyed hash for the tamper-evident audit chain.
const auditMac = (data) => crypto.createHmac('sha256', AUDIT_KEY).update(data).digest('hex');

/* ---------- TOTP ---------- */

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32Encode(buf) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

function base32Decode(str) {
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of str.replace(/=+$/, '').toUpperCase()) {
    const idx = B32.indexOf(ch);
    if (idx === -1) throw new Error('Invalid base32');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

const STEP_SECONDS = 30;
const currentStep = (now = Date.now()) => Math.floor(now / 1000 / STEP_SECONDS);

function hotp(secret, step) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const mac = crypto.createHmac('sha1', base32Decode(secret)).update(counter).digest();
  const offset = mac[mac.length - 1] & 0x0f;
  const code = (mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000;
  return String(code).padStart(6, '0');
}

function generateSecret() {
  return base32Encode(crypto.randomBytes(20)); // 160-bit, as recommended by RFC 4226
}

/**
 * Checks a 6-digit code within ±1 time step (allows ~30 s clock drift).
 * Returns the matched step, or null. Steps <= lastStep are refused, so a code can't be replayed.
 */
function verifyTotp(secret, code, lastStep = -1, now = Date.now()) {
  if (typeof code !== 'string' || !/^\d{6}$/.test(code)) return null;
  const step = currentStep(now);
  for (const s of [step - 1, step, step + 1]) {
    if (s <= lastStep) continue;
    const expected = hotp(secret, s);
    if (crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(code))) return s;
  }
  return null;
}

function otpauthUri(secret, accountName, issuer = 'Paws & Homes') {
  const label = encodeURIComponent(`${issuer}:${accountName}`);
  return `otpauth://totp/${label}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=${STEP_SECONDS}`;
}

/* ---------- Recovery codes ---------- */

const RC_ALPHABET = 'abcdefghjkmnpqrstuvwxyz23456789'; // no look-alike characters
const hashCode = (code) => crypto.createHash('sha256').update(normalizeRecovery(code)).digest('hex');
const normalizeRecovery = (code) => String(code).toLowerCase().replace(/[^a-z0-9]/g, '');

function generateRecoveryCodes(count = 10) {
  const codes = [];
  for (let i = 0; i < count; i++) {
    let c = '';
    for (let j = 0; j < 10; j++) c += RC_ALPHABET[crypto.randomInt(RC_ALPHABET.length)];
    codes.push(`${c.slice(0, 5)}-${c.slice(5)}`);
  }
  return { codes, hashes: codes.map(hashCode) };
}

/** Returns the remaining hashes if the code matched one (it is consumed), else null. */
function useRecoveryCode(storedJson, code) {
  if (typeof code !== 'string' || normalizeRecovery(code).length !== 10) return null;
  let hashes;
  try {
    hashes = JSON.parse(storedJson || '[]');
  } catch {
    return null;
  }
  const h = Buffer.from(hashCode(code));
  const idx = hashes.findIndex((x) => x.length === h.length && crypto.timingSafeEqual(Buffer.from(x), h));
  if (idx === -1) return null;
  hashes.splice(idx, 1);
  return hashes;
}

module.exports = {
  encrypt, decrypt, sealPii, openPii, isSealed, auditMac, generateSecret, verifyTotp, otpauthUri, hotp, currentStep,
  generateRecoveryCodes, useRecoveryCode,
};
