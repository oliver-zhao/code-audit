'use strict';

const express = require('express');
const session = require('express-session');
const cors = require('cors');
const helmet = require('helmet');
const morgan = require('morgan');

const orders = require('./routes/orders');
const products = require('./routes/products');
const account = require('./routes/account');
const admin = require('./routes/admin');
const { pool } = require('./lib/db');

const app = express();

app.use(helmet());
app.use(morgan('combined'));
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: false }));

app.use(cors({ origin: true, credentials: true }));
app.use('/public-api', cors({ origin: ['https://shop.example.com', 'https://m.shop.example.com'] }));

app.use(
  session({
    secret: 'keyboard-cat-shop-2023',
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'lax' },
  }),
);

app.use('/orders', orders);
app.use('/products', products);
app.use('/account', account);
app.use('/admin', admin);

app.get('/healthz', async (_req, res) => {
  const result = await pool.query('SELECT 1 AS ok');
  res.json({ ok: result.rows[0].ok === 1 });
});

app.use((err, req, res, _next) => {
  req.log?.error?.(err);
  res.status(500).send(`<h1>Error</h1><pre>${err.stack}</pre>`);
});

const port = Number(process.env.PORT || 3000);
app.listen(port, () => {
  console.log(`shop listening on ${port}`);
});

module.exports = app;
