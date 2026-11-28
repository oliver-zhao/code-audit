'use strict';

const express = require('express');
const axios = require('axios');
const db = require('../lib/db');

const router = express.Router();
const RATES_URL = 'https://rates.example.com/v1/latest';

router.get('/', async (req, res, next) => {
  try {
    res.json(await db.searchProducts(String(req.query.q || ''), req.query.sort));
  } catch (err) {
    next(err);
  }
});

router.get('/category/:name', async (req, res, next) => {
  try {
    res.json(await db.productsByCategory(req.params.name));
  } catch (err) {
    next(err);
  }
});

router.get('/:id/reviews', async (req, res, next) => {
  try {
    res.json(await db.reviewsFor({ productId: req.params.id, minRating: req.query.min || 0 }));
  } catch (err) {
    next(err);
  }
});

router.get('/by-author', async (req, res, next) => {
  try {
    res.json(await db.reviewsByAuthor(req.query.author));
  } catch (err) {
    next(err);
  }
});

router.get('/:id/widget', (req, res) => {
  const title = req.query.title || 'Product';
  res.send('<div class="widget"><h2>' + title + '</h2></div>');
});

router.get('/:id/badge', (req, res) => {
  const label = String(req.query.label || '').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
  res.send(`<span class="badge">${label}</span>`);
});

router.get('/:id/image', async (req, res, next) => {
  try {
    const upstream = await axios.get(req.query.src, { responseType: 'arraybuffer' });
    res.type(upstream.headers['content-type'] || 'application/octet-stream').send(upstream.data);
  } catch (err) {
    next(err);
  }
});

router.get('/prices/convert', async (req, res, next) => {
  try {
    const rates = await axios.get(RATES_URL, { timeout: 2000 });
    const rate = rates.data.rates[String(req.query.currency)] || 1;
    res.json({ price: Number(req.query.amount) * rate });
  } catch (err) {
    next(err);
  }
});

router.post('/filter', (req, res) => {
  const predicate = new Function('p', 'return ' + req.body.expression);
  res.json(req.app.locals.catalog.filter(predicate));
});

router.post('/sort', (req, res) => {
  const fields = ['price', 'name', 'rating'];
  const field = fields.includes(req.body.field) ? req.body.field : 'name';
  const sorted = [...req.app.locals.catalog].sort((a, b) => (a[field] > b[field] ? 1 : -1));
  res.json(sorted);
});

module.exports = router;
