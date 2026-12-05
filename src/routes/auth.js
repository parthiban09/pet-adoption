'use strict';
const crypto = require('node:crypto');
const express = require('express');
const bcrypt = require('bcryptjs');
const rateLimit = require('express-rate-limit');
const config = require('../config');
const { db } = require('../db');
const {
  SESSION_COOKIE, httpError, establishSession, flash, safeRedirectPath, audit, Form, EMAIL_RE,
} = require('../security');
const mfa = require('../mfa');

const MFA_TTL_MS = 5 * 60 * 1000;
const MFA_MAX_TRIES = 5;

const router = express.Router();

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: config.authRateLimit,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  skip: (req) => req.method === 'GET',
  handler: (req, res, next) => next(httpError(429, 'Too many attempts. Please wait 15 minutes and try again.')),
});

// Compared against when the email is unknown so response time doesn't reveal account existence.
const DUMMY_HASH = bcrypt.hashSync(crypto.randomBytes(16).toString('hex'), config.bcryptCost);

const COMMON_PASSWORDS = new Set([
  'password1234', 'password12345', 'password123456', '123456789012', '1234567890123', 'qwertyuiop12', 'qwertyuiop123',
  'iloveyou1234', 'letmein12345', 'adoptapet123', 'welcome12345', 'administrator', 'admin1234567', 'changeme1234',
  'passw0rd1234', 'p@ssword1234', 'p@ssw0rd1234', 'football1234', 'baseball1234', 'sunshine1234', 'princess1234',
  'dragon123456', 'monkey123456', 'abcdefghijkl', 'abc123456789', 'aaaaaaaaaaaa', '111111111111', '000000000000',
  'qwerty123456', 'trustno11234', 'superman1234', 'iloveyou12345', 'pawsandhomes', 'pawsandhomes1', 'petadoption1',
  'adoptme12345', 'doglover1234', 'catlover1234', 'puppylove123', 'kittycat1234',
]);

const q = {
  byEmail: db.prepare('SELECT * FROM users WHERE email = ?'),
  insert: db.prepare('INSERT INTO users (email, name, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)'),
  fail: db.prepare('UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?'),
  reset: db.prepare('UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?'),
  byId: db.prepare('SELECT * FROM users WHERE id = ?'),
  setLastStep: db.prepare('UPDATE users SET totp_last_step = ? WHERE id = ?'),
  setRecovery: db.prepare('UPDATE users SET recovery_codes = ? WHERE id = ?'),
};

function passwordErrors(password, confirm, email) {
  const errors = [];
  if (typeof password !== 'string' || password.length < 12) errors.push('Password must be at least 12 characters.');
  else if (Buffer.byteLength(password) > 72) errors.push('Password is too long (max 72 bytes).');
  else if (COMMON_PASSWORDS.has(password.toLowerCase()) || password.toLowerCase() === email)
    errors.push('That password is too easy to guess.');
  else if (/^(.)\1+$/.test(password)) errors.push('Password cannot be a single repeated character.');
  else if (typeof email === 'string' && email.split('@')[0].length >= 4 && password.toLowerCase().includes(email.split('@')[0].toLowerCase()))
    errors.push('Password must not contain your email name.');
  if (password !== confirm) errors.push('Passwords do not match.');
  return errors;
}

router.get('/register', (req, res) => {
  if (req.user) return res.redirect('/pets');
  res.render('auth/register', { title: 'Create account', values: {}, errors: [] });
});

router.post('/register', authLimiter, async (req, res) => {
  const form = new Form(req.body);
  const name = form.str('name', { label: 'Name', min: 1, max: 80 });
  const email = form.str('email', { label: 'Email', max: 254, pattern: EMAIL_RE, patternMsg: 'Enter a valid email.' }).toLowerCase();
  form.errors.push(...passwordErrors(req.body.password, req.body.confirm, email));

  if (form.ok && q.byEmail.get(email)) form.errors.push('An account with that email already exists. Try logging in.');
  if (!form.ok) {
    return res.status(400).render('auth/register', { title: 'Create account', values: form.values, errors: form.errors });
  }

  const hash = await bcrypt.hash(req.body.password, config.bcryptCost);
  const { lastInsertRowid } = q.insert.run(email, name, hash, 'user', Date.now());
  const user = { id: Number(lastInsertRowid) };
  audit(req, 'user.register', email, user.id);
  await establishSession(req, user);
  flash(req, 'success', `Welcome, ${name}! Your account was created.`);
  res.redirect('/pets');
});

router.get('/login', (req, res) => {
  if (req.user) return res.redirect('/pets');
  res.render('auth/login', { title: 'Log in', email: '', next: safeRedirectPath(req.query.next), error: null });
});

router.post('/login', authLimiter, async (req, res) => {
  const email = typeof req.body.email === 'string' ? req.body.email.trim().toLowerCase().slice(0, 254) : '';
  const password = typeof req.body.password === 'string' ? req.body.password.slice(0, 128) : '';
  const next = safeRedirectPath(req.body.next);
  const user = email ? q.byEmail.get(email) : undefined;
  const now = Date.now();
  const locked = Boolean(user?.locked_until && user.locked_until > now);

  // Always run bcrypt so timing is similar for unknown / locked / wrong-password cases.
  const passwordOk = await bcrypt.compare(password, user ? user.password_hash : DUMMY_HASH);

  if (!user || locked || !passwordOk) {
    if (user && !locked) {
      const failures = user.failed_logins + 1;
      if (failures >= config.maxFailedLogins) {
        q.fail.run(0, now + config.lockoutMs, user.id);
        audit(req, 'auth.lockout', email, user.id);
      } else {
        q.fail.run(failures, null, user.id);
      }
    }
    audit(req, 'auth.login_failed', email, user?.id ?? null);
    return res.status(401).render('auth/login', {
      title: 'Log in',
      email,
      next,
      error: 'Invalid email or password, or the account is temporarily locked.',
    });
  }

  q.reset.run(user.id);

  if (user.totp_enabled) {
    // Password was right; hold a short-lived "half-logged-in" state until the second factor is checked.
    await new Promise((resolve, reject) => req.session.regenerate((e) => (e ? reject(e) : resolve())));
    req.session.mfa = { userId: user.id, at: Date.now(), tries: 0, next };
    audit(req, 'auth.password_ok_mfa_pending', email, user.id);
    return res.redirect('/login/2fa');
  }

  await establishSession(req, user);
  audit(req, 'auth.login', email, user.id);
  res.redirect(next);
});

function pendingMfa(req) {
  const m = req.session.mfa;
  if (!m || Date.now() - m.at > MFA_TTL_MS) {
    delete req.session.mfa;
    return null;
  }
  return m;
}

router.get('/login/2fa', (req, res) => {
  if (req.user) return res.redirect('/pets');
  if (!pendingMfa(req)) return res.redirect('/login');
  res.render('auth/2fa', { title: 'Two-step verification', error: null });
});

router.post('/login/2fa', authLimiter, async (req, res) => {
  const m = pendingMfa(req);
  if (!m) {
    flash(req, 'error', 'Your sign-in took too long. Please log in again.');
    return res.redirect('/login');
  }
  const user = q.byId.get(m.userId);
  if (!user || !user.totp_enabled) return res.redirect('/login');

  const raw = typeof req.body.code === 'string' ? req.body.code.trim().slice(0, 20) : '';
  let ok = false;
  let method = 'totp';
  const digits = raw.replace(/\s/g, '');
  if (/^\d{6}$/.test(digits)) {
    const step = mfa.verifyTotp(mfa.decrypt(user.totp_secret), digits, user.totp_last_step);
    if (step !== null) {
      q.setLastStep.run(step, user.id); // a code can never be used twice
      ok = true;
    }
  } else {
    const remaining = mfa.useRecoveryCode(user.recovery_codes, raw);
    if (remaining) {
      q.setRecovery.run(JSON.stringify(remaining), user.id);
      ok = true;
      method = 'recovery';
    }
  }

  if (!ok) {
    m.tries += 1;
    audit(req, 'auth.mfa_failed', user.email, user.id);
    if (m.tries >= MFA_MAX_TRIES) {
      delete req.session.mfa;
      flash(req, 'error', 'Too many incorrect codes. Please log in again.');
      return res.redirect('/login');
    }
    return res.status(401).render('auth/2fa', { title: 'Two-step verification', error: 'That code is not valid. Check your authenticator app and try again.' });
  }

  const next = m.next;
  await establishSession(req, user);
  audit(req, method === 'recovery' ? 'auth.login_recovery_code' : 'auth.login_2fa', user.email, user.id);
  if (method === 'recovery') flash(req, 'warning', 'You signed in with a recovery code. Each code works once; generate new ones in Account settings if you are running low.');
  res.redirect(next);
});

router.post('/logout', (req, res, next) => {
  if (req.user) audit(req, 'auth.logout');
  req.session.destroy((err) => {
    if (err) return next(err);
    res.clearCookie(SESSION_COOKIE, { httpOnly: true, sameSite: 'lax', secure: config.isProd });
    res.redirect('/pets');
  });
});

module.exports = router;

module.exports.passwordErrors = passwordErrors;
