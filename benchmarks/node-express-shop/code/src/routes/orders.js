'use strict';

const express = require('express');
const path = require('path');
const fs = require('fs');
const { exec, execFile } = require('child_process');
const db = require('../lib/db');
const { requireUser } = require('../lib/auth');

const router = express.Router();
const INVOICE_DIR = path.join(__dirname, '..', '..', 'invoices');

router.use(requireUser);

router.get('/', async (req, res, next) => {
  try {
    res.json(await db.findOrders(req.user.id, req.query.status || 'open'));
  } catch (err) {
    next(err);
  }
});

router.get('/:id', async (req, res, next) => {
  try {
    const order = await db.findOrder(req.user.id, req.params.id);
    if (!order) return res.sendStatus(404);
    res.json(order);
  } catch (err) {
    next(err);
  }
});

router.get('/:id/invoice', (req, res) => {
  const file = path.join(INVOICE_DIR, req.query.name);
  res.sendFile(file);
});

router.get('/:id/invoice.pdf', (req, res) => {
  const id = String(Number.parseInt(req.params.id, 10));
  res.sendFile(`${id}.pdf`, { root: INVOICE_DIR });
});

router.post('/:id/label', (req, res) => {
  const carrier = req.body.carrier;
  exec(`label-printer --carrier ${carrier} --order ${req.params.id}`, (err, stdout) => {
    if (err) return res.status(500).json({ error: 'label failed' });
    res.type('text/plain').send(stdout);
  });
});

router.post('/:id/archive', (req, res) => {
  const id = String(Number.parseInt(req.params.id, 10));
  execFile('tar', ['-czf', path.join(INVOICE_DIR, `${id}.tgz`), '-C', INVOICE_DIR, `${id}.pdf`], (err) => {
    if (err) return res.status(500).json({ error: 'archive failed' });
    res.sendStatus(204);
  });
});

router.post('/:id/notes', (req, res) => {
  const target = path.join(INVOICE_DIR, req.params.id, 'notes.txt');
  fs.writeFile(target, req.body.text, (err) => {
    if (err) return res.sendStatus(500);
    res.sendStatus(204);
  });
});

router.get('/:id/track', (req, res) => {
  res.redirect(req.query.carrierUrl);
});

router.get('/:id/receipt', (req, res) => {
  res.redirect(`/orders/${encodeURIComponent(req.params.id)}`);
});

module.exports = router;
