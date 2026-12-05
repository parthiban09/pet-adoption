'use strict';
const express = require('express');
const { db } = require('../db');
const { httpError, requireAuth, flash, audit, parseId } = require('../security');
const { openApplication } = require('../pii');

const router = express.Router();
router.use(requireAuth);

const q = {
  mine: db.prepare(`
    SELECT a.*, p.name AS pet_name, p.species AS pet_species
    FROM applications a JOIN pets p ON p.id = a.pet_id
    WHERE a.user_id = ? ORDER BY a.created_at DESC`),
  // Ownership is part of the WHERE clause: other users' ids simply aren't found (no IDOR).
  ownPending: db.prepare("SELECT id FROM applications WHERE id = ? AND user_id = ? AND status = 'pending'"),
  withdraw: db.prepare("UPDATE applications SET status = 'withdrawn', decided_at = ? WHERE id = ?"),
};

router.get('/', (req, res) => {
  res.render('applications/index', { title: 'My applications', apps: q.mine.all(req.user.id).map(openApplication) });
});

router.post('/:id/withdraw', (req, res) => {
  const id = parseId(req.params.id);
  const app = id && q.ownPending.get(id, req.user.id);
  if (!app) throw httpError(404, 'Application not found.');
  q.withdraw.run(Date.now(), app.id);
  audit(req, 'application.withdraw', `application=${app.id}`);
  flash(req, 'success', 'Application withdrawn.');
  res.redirect('/applications');
});

module.exports = router;
