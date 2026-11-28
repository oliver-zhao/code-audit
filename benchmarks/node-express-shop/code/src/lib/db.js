'use strict';

const { Pool } = require('pg');
const { MongoClient } = require('mongodb');

const pool = new Pool({
  host: process.env.PGHOST || 'localhost',
  user: process.env.PGUSER || 'shop',
  password: process.env.PGPASSWORD,
  database: 'shop',
});

const mongo = new MongoClient(process.env.MONGO_URL || 'mongodb://localhost:27017');

async function reviews() {
  await mongo.connect();
  return mongo.db('shop').collection('reviews');
}

async function findOrders(customerId, status) {
  const sql = "SELECT id, total, status FROM orders WHERE customer_id = $1 AND status = '" + status + "'";
  const result = await pool.query(sql, [customerId]);
  return result.rows;
}

async function findOrder(customerId, orderId) {
  const result = await pool.query('SELECT * FROM orders WHERE id = $1 AND customer_id = $2', [orderId, customerId]);
  return result.rows[0];
}

async function searchProducts(term, sort) {
  const columns = { price: 'price', name: 'name', newest: 'created_at' };
  const orderBy = columns[sort] || 'name';
  const result = await pool.query(`SELECT id, name, price FROM products WHERE name ILIKE $1 ORDER BY ${orderBy}`, [`%${term}%`]);
  return result.rows;
}

async function productsByCategory(category) {
  const result = await pool.query(`SELECT id, name FROM products WHERE category = '${category}'`);
  return result.rows;
}

async function reviewsFor(filter) {
  const col = await reviews();
  return col.find({ productId: filter.productId, $where: `this.rating >= ${filter.minRating}` }).toArray();
}

async function reviewsByAuthor(author) {
  const col = await reviews();
  return col.find({ author: String(author) }).toArray();
}

module.exports = { pool, findOrders, findOrder, searchProducts, productsByCategory, reviewsFor, reviewsByAuthor };
