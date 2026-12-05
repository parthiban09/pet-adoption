'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const config = require('./config');

fs.mkdirSync(path.dirname(config.dbPath), { recursive: true });
fs.mkdirSync(config.uploadsDir, { recursive: true });

const db = new DatabaseSync(config.dbPath);
db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;
  PRAGMA busy_timeout = 5000;

  CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY,
    email         TEXT NOT NULL UNIQUE COLLATE NOCASE,
    name          TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user','admin')),
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until  INTEGER,
    created_at    INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS pets (
    id          INTEGER PRIMARY KEY,
    name        TEXT NOT NULL,
    species     TEXT NOT NULL CHECK (species IN ('dog','cat','rabbit','bird','other')),
    breed       TEXT NOT NULL DEFAULT '',
    age_months  INTEGER NOT NULL CHECK (age_months BETWEEN 0 AND 360),
    sex         TEXT NOT NULL CHECK (sex IN ('male','female','unknown')),
    description TEXT NOT NULL,
    photo       TEXT,
    status      TEXT NOT NULL DEFAULT 'available' CHECK (status IN ('available','pending','adopted')),
    created_at  INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS applications (
    id         INTEGER PRIMARY KEY,
    pet_id     INTEGER NOT NULL REFERENCES pets(id) ON DELETE CASCADE,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    phone      TEXT NOT NULL,
    home_type  TEXT NOT NULL CHECK (home_type IN ('house','apartment','farm','other')),
    message    TEXT NOT NULL,
    status     TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected','withdrawn')),
    created_at INTEGER NOT NULL,
    decided_at INTEGER
  );
  CREATE INDEX IF NOT EXISTS idx_app_user ON applications(user_id);
  CREATE INDEX IF NOT EXISTS idx_app_pet  ON applications(pet_id);

  CREATE TABLE IF NOT EXISTS sessions (
    sid     TEXT PRIMARY KEY,
    sess    TEXT NOT NULL,
    expires INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS audit_log (
    id         INTEGER PRIMARY KEY,
    user_id    INTEGER,
    action     TEXT NOT NULL,
    detail     TEXT NOT NULL DEFAULT '',
    ip         TEXT,
    created_at INTEGER NOT NULL
  );
`);

// Detailed profile columns, added in place so existing databases upgrade automatically.
const PET_COLUMNS = {
  size: "TEXT NOT NULL DEFAULT 'medium' CHECK (size IN ('small','medium','large','xlarge'))",
  weight_kg: 'REAL CHECK (weight_kg IS NULL OR weight_kg BETWEEN 0 AND 120)',
  colour: "TEXT NOT NULL DEFAULT ''",
  energy: "TEXT NOT NULL DEFAULT 'medium' CHECK (energy IN ('low','medium','high'))",
  vaccinated: 'INTEGER NOT NULL DEFAULT 0 CHECK (vaccinated IN (0,1))',
  neutered: 'INTEGER NOT NULL DEFAULT 0 CHECK (neutered IN (0,1))',
  microchipped: 'INTEGER NOT NULL DEFAULT 0 CHECK (microchipped IN (0,1))',
  house_trained: 'INTEGER NOT NULL DEFAULT 0 CHECK (house_trained IN (0,1))',
  good_with_kids: "TEXT NOT NULL DEFAULT 'unknown' CHECK (good_with_kids IN ('yes','no','unknown'))",
  good_with_dogs: "TEXT NOT NULL DEFAULT 'unknown' CHECK (good_with_dogs IN ('yes','no','unknown'))",
  good_with_cats: "TEXT NOT NULL DEFAULT 'unknown' CHECK (good_with_cats IN ('yes','no','unknown'))",
  temperament: "TEXT NOT NULL DEFAULT ''",
  medical_notes: "TEXT NOT NULL DEFAULT ''",
  adoption_fee: 'INTEGER NOT NULL DEFAULT 0 CHECK (adoption_fee BETWEEN 0 AND 5000)',
  location: "TEXT NOT NULL DEFAULT ''",
  arrival_date: "TEXT NOT NULL DEFAULT ''",
};
const existing = new Set(db.prepare('PRAGMA table_info(pets)').all().map((c) => c.name));
for (const [name, def] of Object.entries(PET_COLUMNS)) {
  if (!existing.has(name)) db.exec(`ALTER TABLE pets ADD COLUMN ${name} ${def}`);
}

const USER_COLUMNS = {
  totp_secret: 'TEXT', // AES-256-GCM encrypted, see mfa.js
  totp_enabled: 'INTEGER NOT NULL DEFAULT 0 CHECK (totp_enabled IN (0,1))',
  totp_last_step: 'INTEGER NOT NULL DEFAULT -1',
  recovery_codes: "TEXT NOT NULL DEFAULT '[]'", // JSON array of SHA-256 hashes
  password_changed_at: 'INTEGER',
};
const userCols = new Set(db.prepare('PRAGMA table_info(users)').all().map((c) => c.name));
for (const [name, def] of Object.entries(USER_COLUMNS)) {
  if (!userCols.has(name)) db.exec(`ALTER TABLE users ADD COLUMN ${name} ${def}`);
}

function transaction(fn) {
  if (db.isTransaction) return fn(); // already inside one: join it
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = fn();
    db.exec('COMMIT');
    return result;
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
}

module.exports = { db, transaction };
