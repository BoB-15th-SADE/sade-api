const express = require('express');
const axios = require('axios');

const app = express();
const ORDERS_URL = process.env.ORDERS_URL || 'http://localhost:8080';

app.get('/api/orders/:id', async (req, res) => {
  const order = await axios.get(`${ORDERS_URL}/orders/${req.params.id}`);
  res.json(order.data);
});

app.listen(3000);
