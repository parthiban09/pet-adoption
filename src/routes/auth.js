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
  'password1234', 'password12345', '123456789012', 'qwertyuiop12', 'iloveyou1234', 'letmein12345', 'adoptapet123',
]);

const q = {
  byEmail: db.prepare('SELECT * FROM users WHERE email = ?'),
  insert: db.prepare('INSERT INTO users (email, name, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)'),
  fail: db.prepare('UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?'),
  reset: db.prepare('UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?'),
};

function passwordErrors(password, confirm, email) {
  const errors = [];
  if (typeof password !== 'string' || password.length < 12) errors.push('Password must be at least 12 characters.');
  else if (Buffer.byteLength(password) > 72) errors.push('Password is too long (max 72 bytes).');
  else if (COMMON_PASSWORDS.has(password.toLowerCase()) || password.toLowerCase() === email)
    errors.push('That password is too easy to guess.');
  else if (/^(.)\1+$/.test(password)) errors.push('Password cannot be a single repeated character.');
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
  await establishSession(req, user);
  audit(req, 'auth.login', email, user.id);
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
