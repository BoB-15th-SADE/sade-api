const express = require('express');
const axios = require('axios');

const router = express.Router();
const USERS_URL = process.env.USERS_URL || 'http://localhost:3001';

function checkToken(req, res, next) {
  if (!req.headers.authorization) {
    return res.status(401).end();
  }
  next();
}

router.post('/orders', checkToken, async (req, res) => {
  const { userId, email } = req.body;
  const user = await axios.get(`${USERS_URL}/api/users/${userId}`);
  await axios.post(`${USERS_URL}/api/users`, { email });
  res.json({ ok: true, user: user.data });
});

router.get('/orders/:id', (req, res) => {
  res.json({ id: req.params.id });
});

module.exports = router;
