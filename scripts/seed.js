'use strict';
// Creates (or resets) the admin account and adds sample pets if the table is empty.
//   ADMIN_EMAIL / ADMIN_PASSWORD from the environment are used when set.
//   Otherwise a random password is generated and written to .dev-admin-credentials (mode 600).
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const bcrypt = require('bcryptjs');
const config = require('../src/config');
const { db } = require('../src/db');

const email = (process.env.ADMIN_EMAIL || 'admin@example.test').toLowerCase();
let password = process.env.ADMIN_PASSWORD;
let generated = false;
if (!password) {
  if (config.isProd) throw new Error('Set ADMIN_PASSWORD when seeding in production.');
  password = crypto.randomBytes(18).toString('base64url');
  generated = true;
}
if (password.length < 12) throw new Error('ADMIN_PASSWORD must be at least 12 characters.');

const hash = bcrypt.hashSync(password, config.bcryptCost);
db.prepare(
  `INSERT INTO users (email, name, password_hash, role, created_at) VALUES (?, 'Administrator', ?, 'admin', ?)
   ON CONFLICT(email) DO UPDATE SET password_hash = excluded.password_hash, role = 'admin', failed_logins = 0, locked_until = NULL`
).run(email, hash, Date.now());

if (generated) {
  const file = path.join(__dirname, '..', '.dev-admin-credentials');
  fs.writeFileSync(file, `ADMIN_EMAIL=${email}\nADMIN_PASSWORD=${password}\n`, { mode: 0o600 });
  console.log(`Admin account ready. Credentials written to ${path.relative(process.cwd(), file)}`);
} else {
  console.log(`Admin account ready: ${email}`);
}

if (db.prepare('SELECT COUNT(*) AS n FROM pets').get().n === 0) {
  const ins = db.prepare(
    'INSERT INTO pets (name, species, breed, age_months, sex, description, status, created_at) VALUES (?,?,?,?,?,?,?,?)'
  );
  const now = Date.now();
  [
    ['Biscuit', 'dog', 'Beagle mix', 26, 'male', 'Friendly, food-motivated and great with kids. Knows sit, stay and paw.', 'available'],
    ['Luna', 'cat', 'Domestic shorthair', 14, 'female', 'Curious and playful. Loves sunny windowsills and feather toys.', 'available'],
    ['Pepper', 'rabbit', 'Holland Lop', 8, 'female', 'Gentle lop-eared bunny, litter trained, enjoys leafy greens.', 'available'],
    ['Max', 'dog', 'German Shepherd', 60, 'male', 'Loyal senior gentleman looking for a calm home with a yard.', 'pending'],
    ['Kiwi', 'bird', 'Budgerigar', 12, 'unknown', 'Cheerful budgie who chirps along to music. Comes with cage.', 'available'],
    ['Mochi', 'cat', 'Ragdoll', 40, 'male', 'Laid-back lap cat. Gets along with other cats and calm dogs.', 'available'],
  ].forEach((p, i) => ins.run(...p, now - i * 1000));
  console.log('Sample pets added.');
}
