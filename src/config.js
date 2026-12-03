'use strict';
const crypto = require('node:crypto');
const path = require('node:path');

const root = path.join(__dirname, '..');
const isProd = process.env.NODE_ENV === 'production';

let sessionSecret = process.env.SESSION_SECRET;
if (!sessionSecret) {
  if (isProd) throw new Error('SESSION_SECRET must be set in production.');
  // Dev only: random per-process secret (sessions reset on restart).
  sessionSecret = crypto.randomBytes(32).toString('hex');
}
if (sessionSecret.length < 32) throw new Error('SESSION_SECRET must be at least 32 characters.');

const int = (v, d) => (Number.isInteger(Number(v)) && v !== undefined && v !== '' ? Number(v) : d);

module.exports = Object.freeze({
  isProd,
  port: int(process.env.PORT, 3000),
  sessionSecret,
  // Set when running behind a reverse proxy / load balancer that terminates TLS.
  trustProxy: process.env.TRUST_PROXY === '1',
  // In production every plain-HTTP request is redirected to HTTPS (set FORCE_HTTPS=0 only for local prod testing).
  forceHttps: isProd && process.env.FORCE_HTTPS !== '0',
  dbPath: process.env.DB_PATH || path.join(root, 'data', 'app.db'),
  uploadsDir: process.env.UPLOADS_DIR || path.join(root, 'data', 'uploads'),
  bcryptCost: int(process.env.BCRYPT_COST, 12),
  sessionIdleMs: 2 * 60 * 60 * 1000, // 2h sliding
  sessionAbsoluteMs: 12 * 60 * 60 * 1000, // 12h hard cap
  maxFailedLogins: 5,
  lockoutMs: 15 * 60 * 1000,
  authRateLimit: int(process.env.AUTH_RATE_LIMIT, 20), // per IP / 15 min
  globalRateLimit: int(process.env.GLOBAL_RATE_LIMIT, 600), // per IP / 15 min
});
