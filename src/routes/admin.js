'use strict';
const express = require('express');
const { db, transaction } = require('../db');
const { httpError, requireAdmin, verifyCsrf, flash, audit, Form, parseId } = require('../security');
const { parseUpload, savePhoto, deletePhoto } = require('../upload');
const { openApplication } = require('../pii');
const auditChain = require('../audit');

const router = express.Router();
router.use(requireAdmin);

const SPECIES = ['dog', 'cat', 'rabbit', 'bird', 'other'];
const SEXES = ['male', 'female', 'unknown'];
const STATUSES = ['available', 'pending', 'adopted'];
const APP_STATUSES = ['pending', 'approved', 'rejected', 'withdrawn'];
const SIZES = ['small', 'medium', 'large', 'xlarge'];
const ENERGY = ['low', 'medium', 'high'];
const TRISTATE = ['yes', 'no', 'unknown'];
const FIELDS = [
  'name', 'species', 'breed', 'age_months', 'sex', 'description', 'status', 'size', 'weight_kg', 'colour', 'energy',
  'vaccinated', 'neutered', 'microchipped', 'house_trained', 'good_with_kids', 'good_with_dogs', 'good_with_cats',
  'temperament', 'medical_notes', 'adoption_fee', 'location', 'arrival_date',
];

const q = {
  pets: db.prepare('SELECT * FROM pets ORDER BY created_at DESC'),
  pet: db.prepare('SELECT * FROM pets WHERE id = ?'),
  insertPet: db.prepare(
    `INSERT INTO pets (${FIELDS.join(', ')}, photo, created_at) VALUES (${FIELDS.map(() => '?').join(', ')}, ?, ?)`
  ),
  updatePet: db.prepare(`UPDATE pets SET ${FIELDS.map((f) => `${f} = ?`).join(', ')}, photo = ? WHERE id = ?`),
  deletePet: db.prepare('DELETE FROM pets WHERE id = ?'),
  pendingCount: db.prepare("SELECT COUNT(*) AS n FROM applications WHERE status = 'pending'"),
  apps: db.prepare(`
    SELECT a.*, p.name AS pet_name, p.status AS pet_status, u.name AS user_name, u.email AS user_email
    FROM applications a JOIN pets p ON p.id = a.pet_id JOIN users u ON u.id = a.user_id
    WHERE a.status = ? ORDER BY a.created_at ASC LIMIT 200`),
  app: db.prepare('SELECT * FROM applications WHERE id = ?'),
  setAppStatus: db.prepare('UPDATE applications SET status = ?, decided_at = ? WHERE id = ?'),
  rejectOthers: db.prepare(
    "UPDATE applications SET status = 'rejected', decided_at = ? WHERE pet_id = ? AND id != ? AND status = 'pending'"
  ),
  setPetStatus: db.prepare('UPDATE pets SET status = ? WHERE id = ?'),
  audit: db.prepare(`
    SELECT l.*, u.email AS user_email FROM audit_log l LEFT JOIN users u ON u.id = l.user_id
    ORDER BY l.id DESC LIMIT 200`),
};

const opts = { SPECIES, SEXES, STATUSES, SIZES, ENERGY, TRISTATE };

router.get('/', (req, res) => {
  res.render('admin/index', { title: 'Admin', pets: q.pets.all(), pending: q.pendingCount.get().n });
});

/* ---------- Pets ---------- */

function validatePet(body, isEdit) {
  const form = new Form(body);
  const DATE = /^20\d{2}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$/;
  const v = {
    name: form.str('name', { label: 'Name', min: 1, max: 60 }),
    species: form.str('species', { label: 'Species', oneOf: SPECIES }),
    breed: form.str('breed', { label: 'Breed', max: 60, optional: true }),
    age_months: form.int('age_months', { label: 'Age (months)', min: 0, max: 360 }),
    sex: form.str('sex', { label: 'Sex', oneOf: SEXES }),
    description: form.str('description', { label: 'About', min: 30, max: 3000, multiline: true }),
    status: isEdit ? form.str('status', { label: 'Status', oneOf: STATUSES }) : 'available',
    size: form.str('size', { label: 'Size', oneOf: SIZES }),
    weight_kg: form.decimal('weight_kg', { label: 'Weight (kg)', min: 0, max: 120, optional: true }),
    colour: form.str('colour', { label: 'Colour / markings', max: 60, optional: true }),
    energy: form.str('energy', { label: 'Energy level', oneOf: ENERGY }),
    vaccinated: form.bool('vaccinated'),
    neutered: form.bool('neutered'),
    microchipped: form.bool('microchipped'),
    house_trained: form.bool('house_trained'),
    good_with_kids: form.str('good_with_kids', { label: 'Good with children', oneOf: TRISTATE }),
    good_with_dogs: form.str('good_with_dogs', { label: 'Good with dogs', oneOf: TRISTATE }),
    good_with_cats: form.str('good_with_cats', { label: 'Good with cats', oneOf: TRISTATE }),
    temperament: form.str('temperament', { label: 'Personality', max: 1000, optional: true, multiline: true }),
    medical_notes: form.str('medical_notes', { label: 'Health notes', max: 1000, optional: true, multiline: true }),
    adoption_fee: form.int('adoption_fee', { label: 'Adoption fee', min: 0, max: 5000 }),
    location: form.str('location', { label: 'Location', max: 80, optional: true }),
    arrival_date: form.str('arrival_date', { label: 'Arrival date', optional: true, pattern: DATE, patternMsg: 'Arrival date must be a valid date.' }),
  };
  return { form, v, row: FIELDS.map((f) => v[f]) };
}

function loadPet(req) {
  const id = parseId(req.params.id);
  const pet = id && q.pet.get(id);
  if (!pet) throw httpError(404, 'Pet not found.');
  return pet;
}

router.get('/pets/new', (req, res) => {
  res.render('admin/pet-form', { title: 'Add pet', pet: null, values: { species: 'dog', sex: 'unknown', size: 'medium', energy: 'medium', good_with_kids: 'unknown', good_with_dogs: 'unknown', good_with_cats: 'unknown', adoption_fee: '150' }, errors: [], ...opts });
});

// Multipart: parse upload into memory, THEN verify CSRF, THEN write the file.
router.post('/pets', parseUpload, verifyCsrf, (req, res) => {
  const { form, v, row } = validatePet(req.body, false);
  if (req.uploadError) form.errors.push(req.uploadError);
  let photo = null;
  if (form.ok && req.file) {
    const saved = savePhoto(req.file);
    if (saved.error) form.errors.push(saved.error);
    else photo = saved.name;
  }
  if (!form.ok) {
    return res.status(400).render('admin/pet-form', { title: 'Add pet', pet: null, values: form.values, errors: form.errors, ...opts });
  }
  const { lastInsertRowid } = q.insertPet.run(...row, photo, Date.now());
  audit(req, 'pet.create', `pet=${lastInsertRowid} ${v.name}`);
  flash(req, 'success', `${v.name} was added.`);
  res.redirect('/admin');
});

router.get('/pets/:id/edit', (req, res) => {
  const pet = loadPet(req);
  res.render('admin/pet-form', { title: `Edit ${pet.name}`, pet, values: pet, errors: [], ...opts });
});

router.post('/pets/:id', parseUpload, verifyCsrf, (req, res) => {
  const pet = loadPet(req);
  const { form, v, row } = validatePet(req.body, true);
  if (req.uploadError) form.errors.push(req.uploadError);
  let photo = req.body.remove_photo === '1' ? null : pet.photo;
  let newPhoto = null;
  if (form.ok && req.file) {
    const saved = savePhoto(req.file);
    if (saved.error) form.errors.push(saved.error);
    else photo = newPhoto = saved.name;
  }
  if (!form.ok) {
    return res.status(400).render('admin/pet-form', { title: `Edit ${pet.name}`, pet, values: form.values, errors: form.errors, ...opts });
  }
  q.updatePet.run(...row, photo, pet.id);
  if (pet.photo && pet.photo !== photo) deletePhoto(pet.photo);
  audit(req, 'pet.update', `pet=${pet.id}${newPhoto ? ' (new photo)' : ''}`);
  flash(req, 'success', `${v.name} was updated.`);
  res.redirect('/admin');
});

router.post('/pets/:id/delete', (req, res) => {
  const pet = loadPet(req);
  q.deletePet.run(pet.id);
  deletePhoto(pet.photo);
  audit(req, 'pet.delete', `pet=${pet.id} ${pet.name}`);
  flash(req, 'success', `${pet.name} was removed.`);
  res.redirect('/admin');
});

/* ---------- Applications ---------- */

router.get('/applications', (req, res) => {
  const status = APP_STATUSES.includes(req.query.status) ? req.query.status : 'pending';
  res.render('admin/applications', { title: 'Applications', apps: q.apps.all(status).map(openApplication), status, APP_STATUSES });
});

router.post('/applications/:id/decide', (req, res) => {
  const id = parseId(req.params.id);
  const decision = req.body.decision;
  if (!id || !['approve', 'reject'].includes(decision)) throw httpError(400, 'Invalid request.');

  const result = transaction(() => {
    const app = q.app.get(id);
    if (!app) throw httpError(404, 'Application not found.');
    if (app.status !== 'pending') throw httpError(409, 'This application has already been decided.');
    const now = Date.now();
    if (decision === 'approve') {
      const pet = q.pet.get(app.pet_id);
      if (pet.status === 'adopted') throw httpError(409, 'This pet has already been adopted.');
      q.setAppStatus.run('approved', now, app.id);
      q.rejectOthers.run(now, app.pet_id, app.id);
      q.setPetStatus.run('adopted', app.pet_id);
    } else {
      q.setAppStatus.run('rejected', now, app.id);
    }
    return app;
  });

  audit(req, `application.${decision}`, `application=${result.id} pet=${result.pet_id}`);
  flash(req, 'success', `Application ${decision === 'approve' ? 'approved' : 'rejected'}.`);
  res.redirect('/admin/applications');
});

router.get('/audit', (req, res) => {
  res.render('admin/audit', { title: 'Audit log', entries: q.audit.all(), chain: auditChain.verify() });
});

module.exports = router;
