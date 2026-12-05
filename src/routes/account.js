'use strict';
const express = require('express');
const bcrypt = require('bcryptjs');
const QRCode = require('qrcode');
const config = require('../config');
const { db, transaction } = require('../db');
const mfa = require('../mfa');
const { SESSION_COOKIE, httpError, requireAuth, flash, audit, Form } = require('../security');
const { passwordErrors } = require('./auth');

const router = express.Router();
router.use(requireAuth);

const q = {
  user: db.prepare('SELECT * FROM users WHERE id = ?'),
  setName: db.prepare('UPDATE users SET name = ? WHERE id = ?'),
  setPassword: db.prepare('UPDATE users SET password_hash = ?, password_changed_at = ? WHERE id = ?'),
  enable2fa: db.prepare('UPDATE users SET totp_secret = ?, totp_enabled = 1, totp_last_step = ?, recovery_codes = ? WHERE id = ?'),
  disable2fa: db.prepare("UPDATE users SET totp_secret = NULL, totp_enabled = 0, totp_last_step = -1, recovery_codes = '[]' WHERE id = ?"),
  setRecovery: db.prepare('UPDATE users SET recovery_codes = ? WHERE id = ?'),
  setLastStep: db.prepare('UPDATE users SET totp_last_step = ? WHERE id = ?'),
  deleteUser: db.prepare("DELETE FROM users WHERE id = ? AND role = 'user'"),
  deleteSessions: db.prepare("DELETE FROM sessions WHERE json_extract(sess, '$.userId') = ?"),
  activity: db.prepare(`
    SELECT action, ip, created_at FROM audit_log
    WHERE user_id = ? AND (action LIKE 'auth.%' OR action LIKE 'account.%')
    ORDER BY id DESC LIMIT 12`),
  // Sign out every other device of this user (sessions are JSON in the sessions table).
  killOtherSessions: db.prepare("DELETE FROM sessions WHERE json_extract(sess, '$.userId') = ? AND sid != ?"),
  otherSessions: db.prepare("SELECT COUNT(*) AS n FROM sessions WHERE json_extract(sess, '$.userId') = ? AND sid != ? AND expires > ?"),
};

const ACTIVITY_LABELS = {
  'auth.login': 'Signed in',
  'auth.login_2fa': 'Signed in with two-step verification',
  'auth.login_recovery_code': 'Signed in with a recovery code',
  'auth.password_ok_mfa_pending': 'Password accepted, waiting for code',
  'auth.login_failed': 'Failed sign-in attempt',
  'auth.mfa_failed': 'Incorrect verification code',
  'auth.lockout': 'Account temporarily locked',
  'auth.logout': 'Signed out',
  'account.password_changed': 'Password changed',
  'account.2fa_enabled': 'Two-step verification turned on',
  'account.2fa_disabled': 'Two-step verification turned off',
  'account.recovery_regenerated': 'New recovery codes generated',
  'account.sessions_revoked': 'Signed out of other devices',
  'account.profile_updated': 'Profile updated',
  'account.delete_failed': 'Failed attempt to delete the account',
};
const RISKY = new Set(['auth.login_failed', 'auth.mfa_failed', 'auth.lockout', 'account.delete_failed']);

function renderAccount(req, res, { errors = {}, status = 200 } = {}) {
  const u = q.user.get(req.user.id);
  const activity = q.activity.all(u.id).map((a) => ({ ...a, label: ACTIVITY_LABELS[a.action] || a.action, risky: RISKY.has(a.action) }));
  res.status(status).render('account/index', {
    title: 'Account & security',
    account: u,
    recoveryLeft: JSON.parse(u.recovery_codes || '[]').length,
    otherSessions: q.otherSessions.get(u.id, req.sessionID, Date.now()).n,
    activity,
    errors,
  });
}

router.get('/', (req, res) => renderAccount(req, res));

router.post('/profile', (req, res) => {
  const form = new Form(req.body);
  const name = form.str('name', { label: 'Name', min: 1, max: 80 });
  if (!form.ok) return renderAccount(req, res, { errors: { profile: form.errors }, status: 400 });
  q.setName.run(name, req.user.id);
  audit(req, 'account.profile_updated');
  flash(req, 'success', 'Profile updated.');
  res.redirect('/account');
});

async function checkPassword(req) {
  const pw = typeof req.body.current_password === 'string' ? req.body.current_password.slice(0, 128) : '';
  return bcrypt.compare(pw, q.user.get(req.user.id).password_hash);
}

router.post('/password', async (req, res) => {
  const errors = [];
  if (!(await checkPassword(req))) errors.push('Your current password is incorrect.');
  errors.push(...passwordErrors(req.body.password, req.body.confirm, req.user.email));
  if (req.body.password && req.body.password === req.body.current_password) errors.push('Choose a password you have not used here before.');
  if (errors.length) return renderAccount(req, res, { errors: { password: errors }, status: 400 });

  const hash = await bcrypt.hash(req.body.password, config.bcryptCost);
  q.setPassword.run(hash, Date.now(), req.user.id);
  q.killOtherSessions.run(req.user.id, req.sessionID);
  // Fresh session id for this device too.
  const userId = req.user.id;
  await new Promise((resolve, reject) => req.session.regenerate((e) => (e ? reject(e) : resolve())));
  req.session.userId = userId;
  req.session.authAt = Date.now();
  audit(req, 'account.password_changed', '', userId);
  flash(req, 'success', 'Password changed. You have been signed out on all other devices.');
  res.redirect('/account');
});

router.post('/sessions/revoke', (req, res) => {
  const { changes } = q.killOtherSessions.run(req.user.id, req.sessionID);
  audit(req, 'account.sessions_revoked', `count=${changes}`);
  flash(req, 'success', changes ? `Signed out of ${changes} other session${changes === 1 ? '' : 's'}.` : 'No other active sessions.');
  res.redirect('/account');
});

/* ---------- Two-step verification ---------- */

router.get('/2fa/setup', async (req, res) => {
  const u = q.user.get(req.user.id);
  if (u.totp_enabled) return res.redirect('/account');
  // Secret lives only in the server-side session until the user proves their app works.
  if (!req.session.pendingTotp) req.session.pendingTotp = mfa.generateSecret();
  const secret = req.session.pendingTotp;
  const qrSvg = await QRCode.toString(mfa.otpauthUri(secret, u.email), { type: 'svg', margin: 1, width: 200, errorCorrectionLevel: 'M' });
  res.render('account/2fa-setup', { title: 'Set up two-step verification', qrSvg, secret: secret.match(/.{1,4}/g).join(' '), error: null });
});

router.post('/2fa/enable', async (req, res) => {
  const u = q.user.get(req.user.id);
  if (u.totp_enabled) return res.redirect('/account');
  const secret = req.session.pendingTotp;
  if (!secret) return res.redirect('/account/2fa/setup');
  const code = typeof req.body.code === 'string' ? req.body.code.replace(/\s/g, '') : '';
  const step = mfa.verifyTotp(secret, code);
  if (step === null) {
    const qrSvg = await QRCode.toString(mfa.otpauthUri(secret, u.email), { type: 'svg', margin: 1, width: 200, errorCorrectionLevel: 'M' });
    return res.status(400).render('account/2fa-setup', {
      title: 'Set up two-step verification', qrSvg, secret: secret.match(/.{1,4}/g).join(' '),
      error: 'That code did not match. Make sure your phone’s time is correct and enter the newest code.',
    });
  }
  const { codes, hashes } = mfa.generateRecoveryCodes();
  q.enable2fa.run(mfa.encrypt(secret), step, JSON.stringify(hashes), u.id);
  delete req.session.pendingTotp;
  audit(req, 'account.2fa_enabled');
  // Shown exactly once; only hashes are stored.
  res.render('account/recovery-codes', { title: 'Save your recovery codes', codes, fresh: true });
});

async function verifySecondFactor(u, code) {
  const c = typeof code === 'string' ? code.trim() : '';
  if (/^\d{6}$/.test(c.replace(/\s/g, ''))) {
    const step = mfa.verifyTotp(mfa.decrypt(u.totp_secret), c.replace(/\s/g, ''), u.totp_last_step);
    if (step !== null) q.setLastStep.run(step, u.id);
    return step !== null;
  }
  const remaining = mfa.useRecoveryCode(u.recovery_codes, c);
  if (remaining) q.setRecovery.run(JSON.stringify(remaining), u.id);
  return Boolean(remaining);
}

router.post('/2fa/disable', async (req, res) => {
  const u = q.user.get(req.user.id);
  if (!u.totp_enabled) return res.redirect('/account');
  const errors = [];
  if (!(await checkPassword(req))) errors.push('Your current password is incorrect.');
  else if (!(await verifySecondFactor(u, req.body.code))) errors.push('That verification code is not valid.');
  if (errors.length) return renderAccount(req, res, { errors: { mfa: errors }, status: 400 });
  q.disable2fa.run(u.id);
  audit(req, 'account.2fa_disabled');
  flash(req, 'warning', 'Two-step verification is now off. Your account is protected by your password only.');
  res.redirect('/account');
});

router.post('/2fa/recovery', async (req, res) => {
  const u = q.user.get(req.user.id);
  if (!u.totp_enabled) throw httpError(400, 'Two-step verification is not enabled.');
  if (!(await checkPassword(req))) return renderAccount(req, res, { errors: { mfa: ['Your current password is incorrect.'] }, status: 400 });
  const { codes, hashes } = mfa.generateRecoveryCodes();
  q.setRecovery.run(JSON.stringify(hashes), u.id);
  audit(req, 'account.recovery_regenerated');
  res.render('account/recovery-codes', { title: 'Your new recovery codes', codes, fresh: false });
});

/* ---------- Right to erasure (GDPR Art. 17) ---------- */

router.post('/delete', async (req, res) => {
  const u = q.user.get(req.user.id);
  if (u.role !== 'user') throw httpError(403, 'Administrator accounts cannot be deleted here.');
  const errors = [];
  if (req.body.confirm_delete !== '1') errors.push('Tick the box to confirm.');
  else if (!(await checkPassword(req))) errors.push('Your current password is incorrect.');
  else if (u.totp_enabled && !(await verifySecondFactor(u, req.body.code))) errors.push('That verification code is not valid.');
  if (errors.length) {
    audit(req, 'account.delete_failed');
    return renderAccount(req, res, { errors: { delete: errors }, status: 400 });
  }

  transaction(() => {
    q.deleteUser.run(u.id); // applications are removed by ON DELETE CASCADE
    q.deleteSessions.run(u.id);
  });
  audit(req, 'account.deleted', `user=${u.id}`, null); // no name or email kept
  await new Promise((resolve) => req.session.regenerate(() => resolve()));
  flash(req, 'success', 'Your account and applications have been deleted.');
  res.clearCookie(SESSION_COOKIE);
  res.redirect('/login');
});

module.exports = router;
