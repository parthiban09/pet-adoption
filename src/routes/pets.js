'use strict';
const express = require('express');
const { db } = require('../db');
const config = require('../config');
const { httpError, requireAuth, flash, audit, Form, parseId } = require('../security');
const { sealApplication } = require('../pii');

const router = express.Router();
const SPECIES = ['dog', 'cat', 'rabbit', 'bird', 'other'];
const HOME_TYPES = ['house', 'apartment', 'farm', 'other'];
const SIZES = ['small', 'medium', 'large', 'xlarge'];

const q = {
  pet: db.prepare('SELECT * FROM pets WHERE id = ?'),
  activeApp: db.prepare(
    "SELECT id, status FROM applications WHERE pet_id = ? AND user_id = ? AND status IN ('pending','approved')"
  ),
  pendingByUser: db.prepare("SELECT COUNT(*) AS n FROM applications WHERE user_id = ? AND status = 'pending'"),
  insertApp: db.prepare(
    'INSERT INTO applications (pet_id, user_id, phone, home_type, message, created_at) VALUES (?, ?, ?, ?, ?, ?)'
  ),
};

// LIKE wildcards in user input are escaped so they match literally.
const likeEscape = (s) => s.replace(/[\\%_]/g, (c) => `\\${c}`);

router.get('/pets', (req, res) => {
  const species = SPECIES.includes(req.query.species) ? req.query.species : '';
  const search = typeof req.query.q === 'string' ? req.query.q.trim().slice(0, 60) : '';
  const size = SIZES.includes(req.query.size) ? req.query.size : '';
  const kids = req.query.kids === '1';

  const where = ["status != 'adopted'"];
  const params = [];
  if (species) {
    where.push('species = ?');
    params.push(species);
  }
  if (size) {
    where.push('size = ?');
    params.push(size);
  }
  if (kids) where.push("good_with_kids = 'yes'");
  if (search) {
    where.push("(name LIKE ? ESCAPE '\\' OR breed LIKE ? ESCAPE '\\' OR colour LIKE ? ESCAPE '\\')");
    const pattern = `%${likeEscape(search)}%`;
    params.push(pattern, pattern, pattern);
  }
  const pets = db
    .prepare(`SELECT * FROM pets WHERE ${where.join(' AND ')} ORDER BY status = 'available' DESC, created_at DESC LIMIT 100`)
    .all(...params);

  const counts = db.prepare("SELECT COUNT(*) AS total, SUM(status = 'available') AS available FROM pets WHERE status != 'adopted'").get();
  res.render('pets/index', { title: 'Adoptable pets', pets, species, search, size, kids, counts, SPECIES, SIZES });
});

function loadPet(req) {
  const id = parseId(req.params.id);
  const pet = id && q.pet.get(id);
  if (!pet) throw httpError(404, 'Pet not found.');
  return pet;
}

function renderPet(req, res, pet, { values = {}, errors = [], status = 200 } = {}) {
  const existing = req.user ? q.activeApp.get(pet.id, req.user.id) : null;
  res.status(status).render('pets/show', { title: pet.name, pet, existing, values, errors, HOME_TYPES });
}

router.get('/pets/:id', (req, res) => renderPet(req, res, loadPet(req)));

router.post('/pets/:id/apply', requireAuth, (req, res) => {
  const pet = loadPet(req);
  if (pet.status !== 'available') throw httpError(409, `${pet.name} is not currently accepting applications.`);
  if (q.activeApp.get(pet.id, req.user.id)) throw httpError(409, 'You already have an application for this pet.');
  if (q.pendingByUser.get(req.user.id).n >= config.maxPendingApplications) {
    throw httpError(429, `You can have at most ${config.maxPendingApplications} applications waiting for a decision. Withdraw one or wait for a reply.`);
  }

  const form = new Form(req.body);
  const phone = form.str('phone', {
    label: 'Phone', min: 7, max: 20, pattern: /^\+?[0-9 ()\-.]{7,20}$/, patternMsg: 'Enter a valid phone number.',
  });
  const homeType = form.str('home_type', { label: 'Home type', oneOf: HOME_TYPES });
  const message = form.str('message', { label: 'Message', min: 20, max: 2000, multiline: true });
  if (!form.ok) return renderPet(req, res, pet, { values: form.values, errors: form.errors, status: 400 });

  const sealed = sealApplication({ petId: pet.id, userId: req.user.id, phone, message });
  q.insertApp.run(pet.id, req.user.id, sealed.phone, homeType, sealed.message, Date.now());
  audit(req, 'application.create', `pet=${pet.id}`);
  flash(req, 'success', `Thanks! Your application for ${pet.name} was submitted.`);
  res.redirect('/applications');
});

module.exports = router;
