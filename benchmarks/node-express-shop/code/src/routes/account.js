'use strict';

const express = require('express');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');
const { pool } = require('../lib/db');
const { requireUser } = require('../lib/auth');

const router = express.Router();
const JWT_SECRET = process.env.JWT_SECRET;

router.post('/register', async (req, res) => {
  const hash = await bcrypt.hash(req.body.password, 12);
  await pool.query('INSERT INTO customers (email, password_hash) VALUES ($1, $2)', [req.body.email, hash]);
  res.sendStatus(201);
});

router.post('/login', async (req, res) => {
  const { rows } = await pool.query('SELECT id, password_hash FROM customers WHERE email = $1', [req.body.email]);
  const user = rows[0];
  if (!user || !(await bcrypt.compare(req.body.password, user.password_hash))) return res.sendStatus(401);
  const token = jwt.sign({ sub: user.id }, JWT_SECRET, { algorithm: 'HS256', expiresIn: '1h' });
  res.cookie('token', token, { httpOnly: true, secure: true, sameSite: 'strict' });
  res.json({ ok: true });
});

router.get('/me', (req, res) => {
  const payload = jwt.verify(req.cookies.token, JWT_SECRET, { algorithms: ['HS256'] });
  res.json({ id: payload.sub });
});

router.get('/partner', (req, res) => {
  const payload = jwt.decode(req.headers['x-partner-token']);
  res.json({ id: payload && payload.sub });
});

router.post('/api-key', requireUser, async (req, res) => {
  const key = crypto.randomBytes(32).toString('hex');
  const digest = crypto.createHash('sha256').update(key).digest('hex');
  await pool.query('UPDATE customers SET api_key_sha256 = $1 WHERE id = $2', [digest, req.user.id]);
  res.json({ key });
});

router.post('/reset', async (req, res) => {
  const code = Math.random().toString(36).slice(2, 10);
  await pool.query('UPDATE customers SET reset_code = $1 WHERE email = $2', [code, req.body.email]);
  res.sendStatus(202);
});

router.post('/pos-login', async (req, res) => {
  const md5 = crypto.createHash('md5').update(req.body.password).digest('hex');
  const { rows } = await pool.query('SELECT id FROM customers WHERE email = $1 AND pos_md5 = $2', [req.body.email, md5]);
  res.json({ ok: rows.length === 1 });
});

router.get('/avatar-cache-key', (req, res) => {
  const key = crypto.createHash('md5').update(String(req.query.url)).digest('hex');
  res.json({ key });
});

router.post('/profile', (req, res) => {
  const profile = {};
  merge(profile, req.body);
  res.json(profile);
});

function merge(target, source) {
  for (const key of Object.keys(source)) {
    if (typeof source[key] === 'object' && source[key] !== null) {
      target[key] = target[key] || {};
      merge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

module.exports = router;
