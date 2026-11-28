// Sample for the SARIF import tests: a query built from request input.
const express = require("express");
const db = require("./pool");

const app = express();

app.get("/user", async (req, res) => {
  const rows = await db.query("SELECT * FROM users WHERE id = " + req.query.id);
  res.json(rows);
});

module.exports = app;
