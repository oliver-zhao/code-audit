'use strict';

const express = require('express');
const vm = require('vm');
const fs = require('fs');
const path = require('path');
const serialize = require('node-serialize');
const libxmljs = require('libxmljs');
const { requireAdmin } = require('../lib/auth');
const { pool } = require('../lib/db');

const router = express.Router();
const REPORT_DIR = path.resolve(__dirname, '..', '..', 'reports');

router.use(requireAdmin);

router.post('/import-feed', (req, res) => {
  const doc = libxmljs.parseXml(req.body.xml, { noent: true });
  res.json({ items: doc.find('//item').length });
});

router.post('/import-feed-strict', (req, res) => {
  const doc = libxmljs.parseXml(req.body.xml, { noent: false, nonet: true });
  res.json({ items: doc.find('//item').length });
});

router.post('/restore-cart', (req, res) => {
  const cart = serialize.unserialize(req.body.state);
  res.json(cart);
});

router.post('/restore-cart-json', (req, res) => {
  const cart = JSON.parse(req.body.state);
  res.json(cart);
});

router.post('/pricing-rule', (req, res) => {
  const context = vm.createContext({ price: Number(req.body.price) });
  const result = vm.runInContext(req.body.rule, context);
  res.json({ result });
});

router.get('/reports/:name', (req, res) => {
  const requested = path.resolve(REPORT_DIR, req.params.name);
  if (!requested.startsWith(REPORT_DIR + path.sep)) return res.sendStatus(400);
  fs.createReadStream(requested).pipe(res);
});

router.get('/raw-report', (req, res) => {
  fs.readFile(req.query.path, 'utf8', (err, text) => {
    if (err) return res.sendStatus(404);
    res.type('text/plain').send(text);
  });
});

router.get('/users', async (req, res) => {
  const limit = Math.min(Number.parseInt(req.query.limit, 10) || 50, 500);
  const { rows } = await pool.query(`SELECT id, email FROM customers ORDER BY id LIMIT ${limit}`);
  res.json(rows);
});

router.get('/audit', (req, res) => {
  const pattern = new RegExp(req.query.match);
  const lines = fs.readFileSync(path.join(REPORT_DIR, 'audit.log'), 'utf8').split('\n');
  res.json(lines.filter((line) => pattern.test(line)));
});

module.exports = router;
