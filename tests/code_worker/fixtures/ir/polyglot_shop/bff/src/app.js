const express = require('express');
const axios = require('axios');

const app = express();
app.use(express.json());
const BILLING_URL = process.env.BILLING_URL || 'http://localhost:8000';

app.get('/api/carts/:id', async (req, res) => {
  const invoice = await axios.get(`${BILLING_URL}/api/invoices/${req.params.id}`);
  res.json({ id: req.params.id, invoice: invoice.data });
});

app.post('/api/checkout', async (req, res) => {
  const { email } = req.body;
  await axios.post(`${BILLING_URL}/api/invoices`, { email });
  res.json({ ok: true });
});

app.listen(3000);
