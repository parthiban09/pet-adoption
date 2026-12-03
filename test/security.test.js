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
  const res = await new Client().get('/pets');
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

test('SQL injection in search is treated as data', async () => {
  const res = await new Client().get(`/pets?q=${encodeURIComponent("' OR 1=1 --")}&species=dog`);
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
  for (const [k, v] of Object.entries({ _csrf, name: 'Evil', species: 'cat', age_months: '3', sex: 'male', description: 'Ten chars or more' }))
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
