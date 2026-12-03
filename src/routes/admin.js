'use strict';
const express = require('express');
const { db, transaction } = require('../db');
const { httpError, requireAdmin, verifyCsrf, flash, audit, Form, parseId } = require('../security');
const { parseUpload, savePhoto, deletePhoto } = require('../upload');

const router = express.Router();
router.use(requireAdmin);

const SPECIES = ['dog', 'cat', 'rabbit', 'bird', 'other'];
const SEXES = ['male', 'female', 'unknown'];
const STATUSES = ['available', 'pending', 'adopted'];
const APP_STATUSES = ['pending', 'approved', 'rejected', 'withdrawn'];

const q = {
  pets: db.prepare('SELECT * FROM pets ORDER BY created_at DESC'),
  pet: db.prepare('SELECT * FROM pets WHERE id = ?'),
  insertPet: db.prepare(
    'INSERT INTO pets (name, species, breed, age_months, sex, description, photo, status, created_at) VALUES (?,?,?,?,?,?,?,?,?)'
  ),
  updatePet: db.prepare(
    'UPDATE pets SET name=?, species=?, breed=?, age_months=?, sex=?, description=?, photo=?, status=? WHERE id=?'
  ),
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

const opts = { SPECIES, SEXES, STATUSES };

router.get('/', (req, res) => {
  res.render('admin/index', { title: 'Admin', pets: q.pets.all(), pending: q.pendingCount.get().n });
});

/* ---------- Pets ---------- */

function validatePet(body, isEdit) {
  const form = new Form(body);
  const v = {
    name: form.str('name', { label: 'Name', min: 1, max: 60 }),
    species: form.str('species', { label: 'Species', oneOf: SPECIES }),
    breed: form.str('breed', { label: 'Breed', max: 60, optional: true }),
    age_months: form.int('age_months', { label: 'Age (months)', min: 0, max: 360 }),
    sex: form.str('sex', { label: 'Sex', oneOf: SEXES }),
    description: form.str('description', { label: 'Description', min: 10, max: 2000, multiline: true }),
    status: isEdit ? form.str('status', { label: 'Status', oneOf: STATUSES }) : 'available',
  };
  return { form, v };
}

function loadPet(req) {
  const id = parseId(req.params.id);
  const pet = id && q.pet.get(id);
  if (!pet) throw httpError(404, 'Pet not found.');
  return pet;
}

router.get('/pets/new', (req, res) => {
  res.render('admin/pet-form', { title: 'Add pet', pet: null, values: { species: 'dog', sex: 'unknown' }, errors: [], ...opts });
});

// Multipart: parse upload into memory, THEN verify CSRF, THEN write the file.
router.post('/pets', parseUpload, verifyCsrf, (req, res) => {
  const { form, v } = validatePet(req.body, false);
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
  const { lastInsertRowid } = q.insertPet.run(v.name, v.species, v.breed, v.age_months, v.sex, v.description, photo, v.status, Date.now());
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
  const { form, v } = validatePet(req.body, true);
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
  q.updatePet.run(v.name, v.species, v.breed, v.age_months, v.sex, v.description, photo, v.status, pet.id);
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
  res.render('admin/applications', { title: 'Applications', apps: q.apps.all(status), status, APP_STATUSES });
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
  res.render('admin/audit', { title: 'Audit log', entries: q.audit.all() });
});

module.exports = router;
