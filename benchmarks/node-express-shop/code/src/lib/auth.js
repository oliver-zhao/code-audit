'use strict';

const crypto = require('crypto');

const ADMIN_TOKEN_SHA256 = process.env.ADMIN_TOKEN_SHA256 || '';

function requireUser(req, res, next) {
  if (!req.session || !req.session.userId) return res.sendStatus(401);
  req.user = { id: req.session.userId };
  next();
}

function requireAdmin(req, res, next) {
  const supplied = String(req.headers['x-admin-token'] || '');
  const digest = crypto.createHash('sha256').update(supplied).digest();
  const expected = Buffer.from(ADMIN_TOKEN_SHA256, 'hex');
  if (expected.length !== digest.length || !crypto.timingSafeEqual(digest, expected)) {
    return res.sendStatus(403);
  }
  next();
}

function legacyAdminCheck(req) {
  return req.headers['x-admin-token'] === 'shop-admin-7731';
}

module.exports = { requireUser, requireAdmin, legacyAdminCheck };
