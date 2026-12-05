'use strict';
const crypto = require('node:crypto');
const config = require('./config');
const { db } = require('./db');

const SESSION_COOKIE = 'pa.sid';
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
// Only these routes may receive multipart bodies; they verify CSRF themselves
// after the upload parser runs (the token is inside the multipart body).
const MULTIPART_ROUTES = [/^\/admin\/pets(?:\/\d+)?$/];

function httpError(status, message) {
  const err = new Error(message);
  err.status = status;
  err.expose = true;
  return err;
}

function safeEqual(a, b) {
  const ba = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

/* ---------- CSRF (synchronizer token stored in the session) ---------- */

function ensureCsrfToken(req) {
  if (!req.session.csrfToken) req.session.csrfToken = crypto.randomBytes(32).toString('hex');
  return req.session.csrfToken;
}

// Exposes csrf() to templates; the token is created lazily when a form renders.
function csrfLocals(req, res, next) {
  res.locals.csrf = () => ensureCsrfToken(req);
  next();
}

function verifyCsrf(req, res, next) {
  if (SAFE_METHODS.has(req.method)) return next();
  const token = typeof req.body?._csrf === 'string' ? req.body._csrf : '';
  if (!req.session.csrfToken || !safeEqual(token, req.session.csrfToken)) {
    return next(httpError(403, 'Your form expired or was invalid. Please reload the page and try again.'));
  }
  next();
}

// Defence in depth: reject state-changing cross-origin requests by Origin header.
function checkOrigin(req, res, next) {
  if (SAFE_METHODS.has(req.method)) return next();
  const origin = req.get('origin');
  if (origin) {
    let host;
    try {
      host = new URL(origin).host;
    } catch {
      host = null;
    }
    if (host !== req.get('host')) return next(httpError(403, 'Cross-origin request blocked.'));
  }
  next();
}

function globalCsrf(req, res, next) {
  if (SAFE_METHODS.has(req.method)) return next();
  if (req.is('multipart/form-data')) {
    if (MULTIPART_ROUTES.some((r) => r.test(req.path))) return next();
    return next(httpError(415, 'Unsupported content type.'));
  }
  verifyCsrf(req, res, next);
}

/* ---------- Session / user loading ---------- */

const findUser = db.prepare('SELECT id, email, name, role, totp_enabled, password_changed_at FROM users WHERE id = ?');

function loadUser(req, res, next) {
  req.user = null;
  res.locals.user = null;
  const s = req.session;
  res.locals.flash = s.flash || null;
  if (s.flash) delete s.flash;

  if (s.userId) {
    if (Date.now() - (s.authAt || 0) > config.sessionAbsoluteMs) {
      return s.destroy(() => {
        res.clearCookie(SESSION_COOKIE);
        res.redirect('/login');
      });
    }
    // Re-read from DB each request so role changes / deletions apply immediately.
    const user = findUser.get(s.userId);
    // A session that began before the latest password change is dead, even if it was missed when
    // other sessions were revoked (defence in depth for stolen cookies).
    if (user && user.password_changed_at && (s.authAt || 0) < user.password_changed_at) {
      return s.destroy(() => {
        res.clearCookie(SESSION_COOKIE);
        res.redirect('/login');
      });
    }
    if (user) {
      req.user = user;
      res.locals.user = user;
    } else {
      delete s.userId;
    }
  }
  next();
}

function establishSession(req, user) {
  return new Promise((resolve, reject) => {
    // New session id on login prevents session fixation.
    req.session.regenerate((err) => {
      if (err) return reject(err);
      req.session.userId = user.id;
      req.session.authAt = Date.now();
      req.session.save((e) => (e ? reject(e) : resolve()));
    });
  });
}

function flash(req, type, msg) {
  req.session.flash = { type, msg };
}

/* ---------- Authorization ---------- */

function requireAuth(req, res, next) {
  if (req.user) return next();
  if (req.method === 'GET') return res.redirect(`/login?next=${encodeURIComponent(req.originalUrl)}`);
  next(httpError(401, 'Please log in.'));
}

// Whole site is members-only: everything except the login/register pages needs a session.
const PUBLIC_PATHS = new Set(['/login', '/login/2fa', '/register']);
function requireLoginForSite(req, res, next) {
  if (PUBLIC_PATHS.has(req.path)) return next();
  if (req.path === '/') return res.redirect(req.user ? '/pets' : '/login');
  requireAuth(req, res, next);
}

function requireAdmin(req, res, next) {
  if (!req.user) return requireAuth(req, res, next);
  if (req.user.role !== 'admin') return next(httpError(403, 'You do not have permission to view this page.'));
  // Administrators can see every applicant's personal data, so a password alone is not enough.
  if (!req.user.totp_enabled) {
    if (req.method !== 'GET') return next(httpError(403, 'Administrators must turn on two-step verification first.'));
    flash(req, 'warning', 'Administrators must turn on two-step verification before using the admin area.');
    return res.redirect('/account/2fa/setup');
  }
  next();
}

// Allow only same-site relative paths to avoid open redirects.
function safeRedirectPath(value, fallback = '/pets') {
  if (typeof value !== 'string' || value.length > 200) return fallback;
  if (!value.startsWith('/') || value.startsWith('//') || value.includes('\\')) return fallback;
  if (/[\u0000-\u001F\u007F]/.test(value)) return fallback;
  return value;
}

/* ---------- Audit log ---------- */

const auditChain = require('./audit');
function audit(req, action, detail = '', userId = req.user?.id ?? null) {
  auditChain.record(userId, action, String(detail).slice(0, 500), req.ip ?? null);
}

/* ---------- Input validation ---------- */

class Form {
  constructor(source) {
    this.src = source || {};
    this.values = {};
    this.errors = [];
  }

  str(name, { label = name, min = 0, max = 200, optional = false, multiline = false, pattern, patternMsg, oneOf } = {}) {
    let v = this.src[name];
    if (typeof v !== 'string') v = ''; // rejects arrays/objects from repeated keys
    const ctrl = multiline ? /[\u0000-\u0009\u000B\u000C\u000E-\u001F\u007F]/g : /[\u0000-\u001F\u007F]/g;
    v = v.normalize('NFC').replace(ctrl, '').trim();
    this.values[name] = v;
    if (!v) {
      if (!optional) this.errors.push(`${label} is required.`);
      return v;
    }
    if (v.length < min) this.errors.push(`${label} must be at least ${min} characters.`);
    else if (v.length > max) this.errors.push(`${label} must be at most ${max} characters.`);
    else if (pattern && !pattern.test(v)) this.errors.push(patternMsg || `${label} is not valid.`);
    else if (oneOf && !oneOf.includes(v)) this.errors.push(`${label} is not a valid choice.`);
    return v;
  }

  int(name, { label = name, min, max } = {}) {
    const raw = typeof this.src[name] === 'string' ? this.src[name].trim() : '';
    this.values[name] = raw;
    if (!/^\d{1,6}$/.test(raw)) {
      this.errors.push(`${label} must be a whole number.`);
      return null;
    }
    const n = Number(raw);
    if (n < min || n > max) this.errors.push(`${label} must be between ${min} and ${max}.`);
    return n;
  }

  // Checkbox: only the exact value "1" counts as ticked.
  bool(name) {
    const v = this.src[name] === '1' ? 1 : 0;
    this.values[name] = v;
    return v;
  }

  decimal(name, { label = name, min, max, optional = false } = {}) {
    const raw = typeof this.src[name] === 'string' ? this.src[name].trim() : '';
    this.values[name] = raw;
    if (!raw) {
      if (!optional) this.errors.push(`${label} is required.`);
      return null;
    }
    if (!/^\d{1,4}(\.\d{1,2})?$/.test(raw)) {
      this.errors.push(`${label} must be a number (up to 2 decimals).`);
      return null;
    }
    const n = Number(raw);
    if (n < min || n > max) this.errors.push(`${label} must be between ${min} and ${max}.`);
    return n;
  }

  get ok() {
    return this.errors.length === 0;
  }
}

const EMAIL_RE = /^[^\s@<>()[\]\\,;:"]+@[^\s@<>()[\]\\,;:"]+\.[a-zA-Z]{2,}$/;

function parseId(value) {
  return /^\d{1,10}$/.test(value) ? Number(value) : null;
}

module.exports = {
  SESSION_COOKIE,
  httpError,
  csrfLocals,
  verifyCsrf,
  globalCsrf,
  checkOrigin,
  loadUser,
  establishSession,
  flash,
  requireAuth,
  requireLoginForSite,
  requireAdmin,
  safeRedirectPath,
  audit,
  Form,
  EMAIL_RE,
  parseId,
};
