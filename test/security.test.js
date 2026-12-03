'use strict';
// End-to-end security tests against a real server on an ephemeral port with a throwaway DB.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'pet-adoption-test-'));
process.env.DB_PATH = path.join(tmp, 'test.db');
process.env.UPLOADS_DIR = path.join(tmp, 'uploads');
process.env.BCRYPT_COST = '4';
process.env.AUTH_RATE_LIMIT = '1000';

const bcrypt = require('bcryptjs');
const { db } = require('../src/db');
const { createApp } = require('../src/app');

let server;
let base;
const ADMIN = { email: 'admin@test.test', password: 'admin-test-pass-123' };
let petId;

class Client {
  constructor() {
    this.cookies = new Map();
  }
  async req(method, url, { form, body, headers = {} } = {}) {
    const h = { ...headers };
    if (this.cookies.size) h.cookie = [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; ');
    if (form) {
      h['content-type'] = 'application/x-www-form-urlencoded';
      body = new URLSearchParams(form).toString();
    }
    const res = await fetch(base + url, { method, headers: h, body, redirect: 'manual' });
    for (const c of res.headers.getSetCookie()) {
      const [pair] = c.split(';');
      const [k, v] = pair.split('=');
      if (/expires=Thu, 01 Jan 1970/i.test(c)) this.cookies.delete(k);
      else this.cookies.set(k, v);
    }
    res.text_ = await res.text();
    return res;
  }
  get(url) {
    return this.req('GET', url);
  }
  async csrf(url = '/login') {
    const res = await this.get(url);
    const m = res.text_.match(/name="_csrf" value="([a-f0-9]+)"/);
    assert.ok(m, `no csrf token on ${url}`);
    return m[1];
  }
  async post(url, form, tokenFrom) {
    const _csrf = await this.csrf(tokenFrom);
    return this.req('POST', url, { form: { ...form, _csrf } });
  }
  async login(email, password) {
    return this.post('/login', { email, password });
  }
  async register(name, email, password = 'correct horse battery') {
    return this.post('/register', { name, email, password, confirm: password }, '/register');
  }
}

before(async () => {
  db.prepare("INSERT INTO users (email,name,password_hash,role,created_at) VALUES (?,?,?,'admin',?)").run(
    ADMIN.email, 'Admin', bcrypt.hashSync(ADMIN.password, 4), Date.now()
  );
  petId = Number(
    db.prepare("INSERT INTO pets (name,species,breed,age_months,sex,description,created_at) VALUES ('Rex','dog','Lab',12,'male','A very good boy indeed.',?)")
      .run(Date.now()).lastInsertRowid
  );
  server = createApp().listen(0);
  await new Promise((r) => server.once('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
});

after(() => {
  server.close();
  fs.rmSync(tmp, { recursive: true, force: true });
});

test('security headers are set and framework is not disclosed', async () => {
  const res = await new Client().get('/login');
  assert.equal(res.status, 200);
  const csp = res.headers.get('content-security-policy');
  assert.match(csp, /script-src 'self'/);
  assert.match(csp, /frame-ancestors 'none'/);
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(res.headers.get('x-powered-by'), null);
  assert.equal(res.headers.get('cache-control'), 'no-store');
});

test('POST without CSRF token is rejected', async () => {
  const c = new Client();
  await c.get('/login');
  const res = await c.req('POST', '/login', { form: { email: ADMIN.email, password: ADMIN.password } });
  assert.equal(res.status, 403);
});

test('cross-origin POST is rejected even with a valid token', async () => {
  const c = new Client();
  const _csrf = await c.csrf();
  const res = await c.req('POST', '/login', {
    form: { email: ADMIN.email, password: ADMIN.password, _csrf },
    headers: { origin: 'https://evil.example' },
  });
  assert.equal(res.status, 403);
});

test('weak passwords are rejected at registration', async () => {
  const res = await new Client().register('Weak', 'weak@test.test', 'short');
  assert.equal(res.status, 400);
  assert.match(res.text_, /at least 12 characters/);
});

test('register sets hardened cookie; login rotates session id (no fixation)', async () => {
  const c = new Client();
  const reg = await c.register('Alice', 'alice@test.test');
  assert.equal(reg.status, 302);
  const raw = reg.headers.getSetCookie().join('\n');
  assert.match(raw, /HttpOnly/i);
  assert.match(raw, /SameSite=Lax/i);

  const c2 = new Client();
  await c2.get('/login'); // anonymous session with csrf token
  const before = c2.cookies.get('pa.sid');
  const res = await c2.login('alice@test.test', 'correct horse battery');
  assert.equal(res.status, 302);
  assert.notEqual(c2.cookies.get('pa.sid'), before);
});

test('logged-out users are redirected; normal users cannot reach admin', async () => {
  const anon = await new Client().get('/admin');
  assert.equal(anon.status, 302);
  assert.match(anon.headers.get('location'), /^\/login\?next=/);

  const c = new Client();
  await c.register('Bob', 'bob@test.test');
  assert.equal((await c.get('/admin')).status, 403);
  const del = await c.post(`/admin/pets/${petId}/delete`, {}, '/pets');
  assert.equal(del.status, 403);
  assert.ok(db.prepare('SELECT 1 FROM pets WHERE id = ?').get(petId));
});

test('users cannot act on other users\' applications (IDOR)', async () => {
  const carol = new Client();
  await carol.register('Carol', 'carol@test.test');
  const apply = await carol.post(`/pets/${petId}/apply`, {
    phone: '+1 555 0100', home_type: 'house', message: '<script>alert(1)</script> I have a big yard and lots of love.',
  }, `/pets/${petId}`);
  assert.equal(apply.status, 302);
  const appId = db.prepare("SELECT id FROM applications WHERE message LIKE '<script>%'").get().id;

  const dave = new Client();
  await dave.register('Dave', 'dave@test.test');
  const res = await dave.post(`/applications/${appId}/withdraw`, {}, '/applications');
  assert.equal(res.status, 404);
  assert.equal(db.prepare('SELECT status FROM applications WHERE id = ?').get(appId).status, 'pending');
});

test('user-supplied content is HTML-escaped (XSS)', async () => {
  const admin = new Client();
  assert.equal((await admin.login(ADMIN.email, ADMIN.password)).status, 302);
  const res = await admin.get('/admin/applications');
  assert.equal(res.status, 200);
  assert.ok(!res.text_.includes('<script>alert(1)</script>'));
  assert.ok(res.text_.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
});

test('whole site requires login: pets, profiles and photos are not public', async () => {
  const anon = new Client();
  for (const url of ['/', '/pets', `/pets/${petId}`, '/uploads/0123456789abcdef0123456789abcdef.jpg', '/applications', '/nope']) {
    const res = await anon.get(url);
    assert.equal(res.status, 302, url);
    assert.match(res.headers.get('location'), /^\/login/, url);
  }
  assert.equal((await anon.get('/register')).status, 200);
});

test('SQL injection in search is treated as data', async () => {
  const c = new Client();
  await c.register('Gina', 'gina@test.test');
  const ok = await c.get('/pets?species=dog');
  assert.ok(ok.text_.includes('Rex'));
  const res = await c.get(`/pets?q=${encodeURIComponent("' OR 1=1 --")}&species=dog`);
  assert.equal(res.status, 200);
  assert.ok(!res.text_.includes('Rex'));
});

test('account locks after repeated failed logins', async () => {
  const c = new Client();
  await c.register('Erin', 'erin@test.test');
  const attacker = new Client();
  for (let i = 0; i < 5; i++) assert.equal((await attacker.login('erin@test.test', 'wrong-password-x')).status, 401);
  // Correct password is refused while locked, with the same generic message.
  const res = await attacker.login('erin@test.test', 'correct horse battery');
  assert.equal(res.status, 401);
  assert.match(res.text_, /Invalid email or password/);
});

test('unknown email and wrong password give identical responses', async () => {
  const a = await new Client().login('nobody@test.test', 'whatever-pass-1');
  const b = await new Client().login(ADMIN.email, 'whatever-pass-1');
  assert.equal(a.status, b.status);
  assert.equal(a.text_.replace(/value="[^"]*"/g, ''), b.text_.replace(/value="[^"]*"/g, ''));
});

test('open redirect via next= is blocked', async () => {
  const c = new Client();
  await c.register('Frank', 'frank@test.test');
  const c2 = new Client();
  const _csrf = await c2.csrf();
  const res = await c2.req('POST', '/login', {
    form: { email: 'frank@test.test', password: 'correct horse battery', next: '//evil.example', _csrf },
  });
  assert.equal(res.headers.get('location'), '/pets');
});

test('upload rejects non-image content disguised as PNG', async () => {
  const admin = new Client();
  await admin.login(ADMIN.email, ADMIN.password);
  const _csrf = await admin.csrf('/admin/pets/new');
  const fd = new FormData();
  for (const [k, v] of Object.entries({
    _csrf, name: 'Evil', species: 'cat', age_months: '3', sex: 'male', size: 'small', energy: 'low',
    good_with_kids: 'yes', good_with_dogs: 'no', good_with_cats: 'unknown', adoption_fee: '50',
    description: 'A perfectly valid description that is long enough.',
  }))
    fd.append(k, v);
  fd.append('photo', new Blob(['<svg onload=alert(1)>'], { type: 'image/png' }), 'x.png');
  const res = await admin.req('POST', '/admin/pets', { body: fd });
  assert.equal(res.status, 400);
  assert.match(res.text_, /not a valid JPEG, PNG or WebP/);
  assert.equal(fs.readdirSync(process.env.UPLOADS_DIR).length, 0);
});

test('multipart without CSRF token is rejected; multipart on other routes is refused', async () => {
  const admin = new Client();
  await admin.login(ADMIN.email, ADMIN.password);
  const fd = new FormData();
  fd.append('name', 'NoToken');
  assert.equal((await admin.req('POST', '/admin/pets', { body: fd })).status, 403);
  assert.equal((await admin.req('POST', '/logout', { body: new FormData() })).status, 415);
});

test('logout destroys the session server-side', async () => {
  const c = new Client();
  await c.login(ADMIN.email, ADMIN.password);
  const sid = c.cookies.get('pa.sid');
  await c.post('/logout', {}, '/pets');
  const replay = new Client();
  replay.cookies.set('pa.sid', sid);
  assert.equal((await replay.get('/admin')).status, 302);
});

test('admin can create a pet with the full profile form and a real image', async () => {
  const admin = new Client();
  await admin.login(ADMIN.email, ADMIN.password);
  const _csrf = await admin.csrf('/admin/pets/new');
  const fd = new FormData();
  const fields = {
    _csrf, name: 'Daisy', species: 'dog', breed: 'Cocker Spaniel', colour: 'Golden', age_months: '20', sex: 'female',
    size: 'medium', weight_kg: '12.5', energy: 'medium', vaccinated: '1', neutered: '1', microchipped: '1',
    house_trained: '1', good_with_kids: 'yes', good_with_dogs: 'yes', good_with_cats: 'no',
    description: 'Daisy is a gentle spaniel who loves walks and cuddles on the sofa.',
    temperament: 'Sweet and calm.', medical_notes: 'All vaccinations up to date.', adoption_fee: '150',
    location: 'Dublin shelter', arrival_date: '2026-11-01',
  };
  for (const [k, v] of Object.entries(fields)) fd.append(k, v);
  const png = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), Buffer.alloc(64)]);
  fd.append('photo', new Blob([png], { type: 'image/png' }), 'daisy.png');
  const res = await admin.req('POST', '/admin/pets', { body: fd });
  assert.equal(res.status, 302, res.text_.match(/<li>(.*?)<\/li>/g)?.join(' '));
  const pet = db.prepare("SELECT * FROM pets WHERE name = 'Daisy'").get();
  assert.equal(pet.weight_kg, 12.5);
  assert.equal(pet.good_with_cats, 'no');
  assert.equal(pet.vaccinated, 1);
  assert.match(pet.photo, /^[a-f0-9]{32}\.png$/);
});

/* ---------- Account security ---------- */
const mfa = require('../src/mfa');

test('changing password requires the current one and signs out other devices', async () => {
  const laptop = new Client();
  await laptop.register('Hana', 'hana@test.test');
  const phone = new Client();
  await phone.login('hana@test.test', 'correct horse battery');
  assert.equal((await phone.get('/account')).status, 200);

  const wrong = await laptop.post('/account/password', {
    current_password: 'not my password', password: 'brand new passphrase', confirm: 'brand new passphrase',
  }, '/account');
  assert.equal(wrong.status, 400);
  assert.match(wrong.text_, /current password is incorrect/);

  const ok = await laptop.post('/account/password', {
    current_password: 'correct horse battery', password: 'brand new passphrase', confirm: 'brand new passphrase',
  }, '/account');
  assert.equal(ok.status, 302);
  assert.equal((await laptop.get('/account')).status, 200, 'this device stays signed in');
  assert.equal((await phone.get('/account')).status, 302, 'other device is signed out');
  assert.equal((await new Client().login('hana@test.test', 'correct horse battery')).status, 401);
  assert.equal((await new Client().login('hana@test.test', 'brand new passphrase')).status, 302);
});

async function enable2fa(client) {
  const setup = await client.get('/account/2fa/setup');
  assert.equal(setup.status, 200);
  assert.match(setup.text_, /<svg/);
  const secret = setup.text_.match(/<code class="secret">([A-Z2-7 ]+)<\/code>/)[1].replace(/ /g, '');
  const res = await client.post('/account/2fa/enable', { code: mfa.hotp(secret, mfa.currentStep()) }, '/account/2fa/setup');
  assert.equal(res.status, 200);
  const codes = [...res.text_.matchAll(/<code>([a-z0-9]{5}-[a-z0-9]{5})<\/code>/g)].map((m) => m[1]);
  assert.equal(codes.length, 10);
  return { secret, codes };
}

test('two-step verification: secret encrypted at rest, code required, no replay, recovery codes single-use', async () => {
  const c = new Client();
  await c.register('Ivan', 'ivan@test.test');
  const { secret, codes } = await enable2fa(c);

  const row = db.prepare("SELECT totp_secret, recovery_codes FROM users WHERE email = 'ivan@test.test'").get();
  assert.ok(!row.totp_secret.includes(secret), 'secret must not be stored in plain text');
  assert.ok(!row.recovery_codes.includes(codes[0]), 'recovery codes stored only as hashes');

  // Password alone is not enough.
  const d = new Client();
  const step1 = await d.login('ivan@test.test', 'correct horse battery');
  assert.equal(step1.headers.get('location'), '/login/2fa');
  assert.equal((await d.get('/pets')).status, 302, 'no access before the second factor');

  assert.equal((await d.post('/login/2fa', { code: '000000' }, '/login/2fa')).status, 401);

  // The code used during setup cannot be replayed; a fresh step works.
  const used = mfa.hotp(secret, mfa.currentStep());
  const replay = await d.post('/login/2fa', { code: used }, '/login/2fa');
  assert.equal(replay.status, 401);
  const next = await d.post('/login/2fa', { code: mfa.hotp(secret, mfa.currentStep() + 1) }, '/login/2fa');
  assert.equal(next.status, 302);
  assert.equal((await d.get('/pets')).status, 200);

  // Recovery code works once only.
  const e = new Client();
  await e.login('ivan@test.test', 'correct horse battery');
  assert.equal((await e.post('/login/2fa', { code: codes[0].toUpperCase() }, '/login/2fa')).status, 302);
  const f = new Client();
  await f.login('ivan@test.test', 'correct horse battery');
  assert.equal((await f.post('/login/2fa', { code: codes[0] }, '/login/2fa')).status, 401);
});

test('2FA step locks out after 5 wrong codes and cannot be skipped by visiting /login/2fa directly', async () => {
  const c = new Client();
  await c.register('Jade', 'jade@test.test');
  await enable2fa(c);
  assert.equal((await new Client().get('/login/2fa')).headers.get('location'), '/login');

  const d = new Client();
  await d.login('jade@test.test', 'correct horse battery');
  for (let i = 0; i < 4; i++) assert.equal((await d.post('/login/2fa', { code: '111111' }, '/login/2fa')).status, 401);
  const last = await d.post('/login/2fa', { code: '111111' }, '/login/2fa');
  assert.equal(last.headers.get('location'), '/login');
  assert.equal((await d.get('/login/2fa')).headers.get('location'), '/login');
});

test('static asset URLs are content-hashed so browsers never use a stale stylesheet', async () => {
  const res = await new Client().get('/login');
  assert.match(res.text_, /href="\/static\/style\.css\?v=[0-9a-f]{10}"/);
});
