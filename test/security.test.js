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
const mfa = require('../src/mfa');

let server;
let base;
const ADMIN = { email: 'admin@test.test', password: 'admin-test-pass-123', secret: mfa.generateSecret() };
let petId;

/* ---------- Tiny valid images for upload tests ---------- */
const zlib = require('node:zlib');
function crc32(buf) {
  let c = ~0;
  for (const b of buf) {
    c ^= b;
    for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
  }
  return ~c >>> 0;
}
function pngChunk(type, data) {
  const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
  const body = Buffer.concat([Buffer.from(type, 'latin1'), data]);
  const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(body));
  return Buffer.concat([len, body, crc]);
}
// 1x1 PNG, optionally with a text chunk carrying "location" metadata.
function makePng(meta) {
  const ihdr = Buffer.from([0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]);
  const idat = zlib.deflateSync(Buffer.from([0, 0x3c, 0x8c, 0x5c]));
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), pngChunk('IHDR', ihdr),
    ...(meta ? [pngChunk('tEXt', Buffer.from(`Comment\0${meta}`, 'latin1'))] : []),
    pngChunk('IDAT', idat), pngChunk('IEND', Buffer.alloc(0)),
  ]);
}
// Minimal JPEG structure with an EXIF (APP1) segment and a comment, around a tiny scan.
function makeJpegWithExif(meta) {
  const seg = (marker, data) => { const h = Buffer.from([0xff, marker, 0, 0]); h.writeUInt16BE(data.length + 2, 2); return Buffer.concat([h, data]); };
  return Buffer.concat([
    Buffer.from([0xff, 0xd8]),
    seg(0xe0, Buffer.from('JFIF\0\x01\x01\0\0\x01\0\x01\0\0', 'latin1')),
    seg(0xe1, Buffer.from(`Exif\0\0${meta}`, 'latin1')),
    seg(0xfe, Buffer.from(`camera ${meta}`, 'latin1')),
    seg(0xda, Buffer.from([1, 1, 0, 0, 63, 0])), Buffer.from([0x12, 0x34]), Buffer.from([0xff, 0xd9]),
  ]);
}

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
  // Admins must use two-step verification. The replay guard is reset first because several
  // tests sign the admin in within the same 30-second window.
  async loginAdmin() {
    db.prepare('UPDATE users SET totp_last_step = -1 WHERE email = ?').run(ADMIN.email);
    const r = await this.login(ADMIN.email, ADMIN.password);
    assert.equal(r.headers.get('location'), '/login/2fa');
    const done = await this.post('/login/2fa', { code: mfa.hotp(ADMIN.secret, mfa.currentStep()) }, '/login/2fa');
    assert.equal(done.status, 302);
    return done;
  }
  async register(name, email, password = 'correct horse battery') {
    return this.post('/register', { name, email, password, confirm: password }, '/register');
  }
}

before(async () => {
  db.prepare("INSERT INTO users (email,name,password_hash,role,created_at,totp_secret,totp_enabled) VALUES (?,?,?,'admin',?,?,1)").run(
    ADMIN.email, 'Admin', bcrypt.hashSync(ADMIN.password, 4), Date.now(), mfa.encrypt(ADMIN.secret)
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
  const appId = db.prepare("SELECT a.id FROM applications a JOIN users u ON u.id = a.user_id WHERE u.email = 'carol@test.test'").get().id;

  const dave = new Client();
  await dave.register('Dave', 'dave@test.test');
  const res = await dave.post(`/applications/${appId}/withdraw`, {}, '/applications');
  assert.equal(res.status, 404);
  assert.equal(db.prepare('SELECT status FROM applications WHERE id = ?').get(appId).status, 'pending');
});

test('user-supplied content is HTML-escaped (XSS)', async () => {
  const admin = new Client();
  await admin.loginAdmin();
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
  await admin.loginAdmin();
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
  await admin.loginAdmin();
  const fd = new FormData();
  fd.append('name', 'NoToken');
  assert.equal((await admin.req('POST', '/admin/pets', { body: fd })).status, 403);
  assert.equal((await admin.req('POST', '/logout', { body: new FormData() })).status, 415);
});

test('logout destroys the session server-side', async () => {
  const c = new Client();
  await c.loginAdmin();
  const sid = c.cookies.get('pa.sid');
  await c.post('/logout', {}, '/pets');
  const replay = new Client();
  replay.cookies.set('pa.sid', sid);
  assert.equal((await replay.get('/admin')).status, 302);
});

test('admin can create a pet with the full profile form and a real image', async () => {
  const admin = new Client();
  await admin.loginAdmin();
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
  fd.append('photo', new Blob([makePng()], { type: 'image/png' }), 'daisy.png');
  const res = await admin.req('POST', '/admin/pets', { body: fd });
  assert.equal(res.status, 302, res.text_.match(/<li>(.*?)<\/li>/g)?.join(' '));
  const pet = db.prepare("SELECT * FROM pets WHERE name = 'Daisy'").get();
  assert.equal(pet.weight_kg, 12.5);
  assert.equal(pet.good_with_cats, 'no');
  assert.equal(pet.vaccinated, 1);
  assert.match(pet.photo, /^[a-f0-9]{32}\.png$/);
});

/* ---------- Account security ---------- */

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

/* ---------- Additional hardening ---------- */

function petForm(_csrf, name) {
  const fd = new FormData();
  for (const [k, v] of Object.entries({
    _csrf, name, species: 'cat', age_months: '8', sex: 'female', size: 'small', energy: 'low',
    good_with_kids: 'yes', good_with_dogs: 'unknown', good_with_cats: 'yes', adoption_fee: '60',
    description: 'A calm and friendly young cat looking for a quiet home.',
  }))
    fd.append(k, v);
  return fd;
}

test('administrators without two-step verification are sent to set it up and cannot change data', async () => {
  db.prepare("INSERT INTO users (email,name,password_hash,role,created_at) VALUES ('admin2@test.test','Admin Two',?,'admin',?)")
    .run(bcrypt.hashSync(ADMIN.password, 4), Date.now());
  const c = new Client();
  assert.equal((await c.login('admin2@test.test', ADMIN.password)).status, 302);
  const res = await c.get('/admin');
  assert.equal(res.status, 302);
  assert.equal(res.headers.get('location'), '/account/2fa/setup');
  const del = await c.post(`/admin/pets/${petId}/delete`, {}, '/account');
  assert.equal(del.status, 403);
  assert.ok(db.prepare('SELECT id FROM pets WHERE id = ?').get(petId), 'pet must not be deleted');
});

test('applicant phone and message are encrypted at rest and bound to their row', async () => {
  const c = new Client();
  await c.register('Kim', 'kim@test.test');
  const res = await c.post(`/pets/${petId}/apply`, {
    phone: '+353 87 765 4321', home_type: 'apartment', message: 'Quiet flat near the park, I work from home most days.',
  }, `/pets/${petId}`);
  assert.equal(res.status, 302);
  const row = db.prepare("SELECT a.* FROM applications a JOIN users u ON u.id = a.user_id WHERE u.email = 'kim@test.test'").get();
  assert.ok(!row.phone.includes('765') && row.phone.startsWith('v1:'), 'phone must be ciphertext');
  assert.ok(!row.message.includes('park') && row.message.startsWith('v1:'), 'message must be ciphertext');
  assert.match((await c.get('/applications')).text_, /Quiet flat near the park/, 'owner still sees the plain text');

  // Copying the ciphertext into another applicant's row must not reveal it there.
  const other = db.prepare("SELECT a.id FROM applications a JOIN users u ON u.id = a.user_id WHERE u.email = 'carol@test.test'").get();
  const original = db.prepare('SELECT message FROM applications WHERE id = ?').get(other.id).message;
  db.prepare('UPDATE applications SET message = ? WHERE id = ?').run(row.message, other.id);
  const admin = new Client();
  await admin.loginAdmin();
  const page = (await admin.get('/admin/applications')).text_;
  assert.match(page, /unreadable: data was altered/);
  db.prepare('UPDATE applications SET message = ? WHERE id = ?').run(original, other.id);
});

test('audit log is hash-chained: editing or deleting an entry is detected', async () => {
  const admin = new Client();
  await admin.loginAdmin();
  assert.match((await admin.get('/admin/audit')).text_, /Integrity check passed/);

  const victim = db.prepare("SELECT id, detail FROM audit_log WHERE action = 'auth.login_failed' ORDER BY id LIMIT 1").get();
  db.prepare("UPDATE audit_log SET detail = 'nothing to see' WHERE id = ?").run(victim.id);
  const tampered = await admin.get('/admin/audit');
  assert.match(tampered.text_, new RegExp(`Integrity check FAILED at entry #${victim.id}`));
  db.prepare('UPDATE audit_log SET detail = ? WHERE id = ?').run(victim.detail, victim.id);
  assert.match((await admin.get('/admin/audit')).text_, /Integrity check passed/);

  const { verify } = require('../src/audit');
  const mid = db.prepare('SELECT * FROM audit_log ORDER BY id LIMIT 1 OFFSET 2').get();
  db.prepare('DELETE FROM audit_log WHERE id = ?').run(mid.id);
  assert.equal(verify().ok, false, 'a deleted entry breaks the chain');
  db.prepare('INSERT INTO audit_log (id,user_id,action,detail,ip,created_at,hash) VALUES (?,?,?,?,?,?,?)')
    .run(mid.id, mid.user_id, mid.action, mid.detail, mid.ip, mid.created_at, mid.hash);
  assert.equal(verify().ok, true);
});

test('uploaded photos are stripped of EXIF / text metadata (e.g. GPS location)', async () => {
  const admin = new Client();
  await admin.loginAdmin();
  for (const [file, type, data] of [
    ['p.png', 'image/png', makePng('GPS 53.3498N 6.2603W')],
    ['j.jpg', 'image/jpeg', makeJpegWithExif('GPS 53.3498N 6.2603W')],
  ]) {
    const fd = petForm(await admin.csrf('/admin/pets/new'), `Meta ${file}`);
    fd.append('photo', new Blob([data], { type }), file);
    const res = await admin.req('POST', '/admin/pets', { body: fd });
    assert.equal(res.status, 302, res.text_.match(/<li>(.*?)<\/li>/g)?.join(' '));
    const { photo } = db.prepare('SELECT photo FROM pets WHERE name = ?').get(`Meta ${file}`);
    const stored = fs.readFileSync(path.join(process.env.UPLOADS_DIR, photo));
    assert.ok(data.includes('53.3498N'), 'test file carries metadata');
    assert.ok(!stored.includes('53.3498N'), `${file}: location metadata must be removed`);
    assert.ok(stored.length < data.length);
  }
});

test('sessions expire after 30 minutes idle and die when the password changes', async () => {
  const c = new Client();
  const res = await c.register('Lena', 'lena@test.test');
  const cookie = res.headers.getSetCookie().find((x) => x.startsWith('pa.sid='));
  const expires = new Date(/Expires=([^;]+)/.exec(cookie)[1]).getTime();
  assert.ok(Math.abs(expires - Date.now() - 30 * 60 * 1000) < 60 * 1000, 'cookie lives about 30 minutes');

  // Simulate a stolen cookie the "sign out other devices" step missed: bump the change time directly.
  assert.equal((await c.get('/account')).status, 200);
  db.prepare("UPDATE users SET password_changed_at = ? WHERE email = 'lena@test.test'").run(Date.now() + 1000);
  assert.equal((await c.get('/account')).status, 302, 'old session rejected');
});

test('members can delete their own account; it needs the password and removes their data', async () => {
  const c = new Client();
  await c.register('Mia', 'mia@test.test');
  await c.post(`/pets/${petId}/apply`, { phone: '+353 1 234 5678', home_type: 'house', message: 'Big garden and two kids who love dogs.' }, `/pets/${petId}`);
  const id = db.prepare("SELECT id FROM users WHERE email = 'mia@test.test'").get().id;
  const other = new Client();
  await other.login('mia@test.test', 'correct horse battery');

  const wrong = await c.post('/account/delete', { current_password: 'nope nope nope', confirm_delete: '1' }, '/account');
  assert.equal(wrong.status, 400);
  assert.ok(db.prepare('SELECT id FROM users WHERE id = ?').get(id));

  const ok = await c.post('/account/delete', { current_password: 'correct horse battery', confirm_delete: '1' }, '/account');
  assert.equal(ok.headers.get('location'), '/login');
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM users WHERE id = ?').get(id).n, 0);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM applications WHERE user_id = ?').get(id).n, 0);
  assert.equal((await other.get('/account')).status, 302, 'other devices are signed out');
  assert.equal((await new Client().login('mia@test.test', 'correct horse battery')).status, 401);
  const log = db.prepare("SELECT user_id, detail FROM audit_log WHERE action = 'account.deleted' ORDER BY id DESC").get();
  assert.ok(!log.detail.includes('mia'), 'no email kept in the log');

  const admin = new Client();
  await admin.loginAdmin();
  const adminTry = await admin.post('/account/delete', { current_password: ADMIN.password, confirm_delete: '1' }, '/account');
  assert.equal(adminTry.status, 403);
});

test('a member can have at most 3 applications waiting for a decision', async () => {
  const ids = ['Ace', 'Bo', 'Cy', 'Dot'].map((n) => Number(db.prepare(
    "INSERT INTO pets (name,species,breed,age_months,sex,description,created_at) VALUES (?,'dog','Mix',24,'male','Friendly dog looking for a home.',?)"
  ).run(n, Date.now()).lastInsertRowid));
  const c = new Client();
  await c.register('Nora', 'nora@test.test');
  const form = { phone: '+353 1 555 0000', home_type: 'house', message: 'Experienced owner with a fenced garden.' };
  for (const id of ids.slice(0, 3)) assert.equal((await c.post(`/pets/${id}/apply`, form, `/pets/${id}`)).status, 302);
  const fourth = await c.post(`/pets/${ids[3]}/apply`, form, `/pets/${ids[3]}`);
  assert.equal(fourth.status, 429);
  assert.match(fourth.text_, /at most 3 applications/);
});

test('security.txt is published and browser hardening headers are present', async () => {
  const txt = await new Client().get('/.well-known/security.txt');
  assert.equal(txt.status, 200);
  assert.match(txt.text_, /^Contact: https?:\/\//m);
  assert.match(txt.text_, /^Expires: \d{4}-\d\d-\d\dT/m);
  const res = await new Client().get('/login');
  assert.match(res.headers.get('content-security-policy'), /require-trusted-types-for 'script'/);
  assert.equal(res.headers.get('cross-origin-embedder-policy'), 'require-corp');
  assert.equal(res.headers.get('cross-origin-opener-policy'), 'same-origin');
});

test('mass assignment: a role field sent at sign-up is ignored', async () => {
  const c = new Client();
  const _csrf = await c.csrf('/register');
  await c.req('POST', '/register', { form: {
    _csrf, name: 'Oscar', email: 'oscar@test.test', password: 'correct horse battery', confirm: 'correct horse battery', role: 'admin',
  } });
  assert.equal(db.prepare("SELECT role FROM users WHERE email = 'oscar@test.test'").get().role, 'user');
  assert.equal((await c.get('/admin')).status, 403);
});

test('logout only works by POST: a GET link cannot sign people out', async () => {
  const c = new Client();
  await c.register('Pia', 'pia@test.test');
  assert.equal((await c.get('/logout')).status, 404);
  assert.equal((await c.get('/account')).status, 200, 'still signed in');
});

test('an application cannot be decided twice (invalid state change returns 409)', async () => {
  const c = new Client();
  await c.register('Quinn', 'quinn@test.test');
  const pid = Number(db.prepare(
    "INSERT INTO pets (name,species,breed,age_months,sex,description,created_at) VALUES ('Zed','dog','Mix',30,'male','Gentle older dog for a calm home.',?)"
  ).run(Date.now()).lastInsertRowid);
  await c.post(`/pets/${pid}/apply`, { phone: '+353 1 222 3333', home_type: 'farm', message: 'Lots of space on our farm and time to train.' }, `/pets/${pid}`);
  const appId = db.prepare('SELECT id FROM applications WHERE pet_id = ?').get(pid).id;
  const admin = new Client();
  await admin.loginAdmin();
  assert.equal((await admin.post(`/admin/applications/${appId}/decide`, { decision: 'reject' }, '/admin/applications')).status, 302);
  assert.equal((await admin.post(`/admin/applications/${appId}/decide`, { decision: 'approve' }, '/admin/applications')).status, 409);
  assert.equal(db.prepare('SELECT status FROM applications WHERE id = ?').get(appId).status, 'rejected');
});

test('passwords containing the email name are refused', async () => {
  const res = await new Client().register('Rosa', 'rosalind@test.test', 'rosalind-secure-pass');
  assert.equal(res.status, 400);
  assert.match(res.text_, /must not contain your email name/);
});
