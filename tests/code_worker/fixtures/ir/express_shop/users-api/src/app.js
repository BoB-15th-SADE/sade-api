const express = require('express');
const users = require('./routes/users');

const app = express();
app.use(express.json());
const prefix = process.env.API_PREFIX || '/v0';
app.use(prefix + '/users', users);
app.get('/health', (req, res) => res.json({ ok: true }));
app.listen(3001);
