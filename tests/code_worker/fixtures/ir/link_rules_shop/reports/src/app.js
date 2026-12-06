const express = require('express');
const axios = require('axios');

const app = express();

app.get('/reports/orders/:id', async (req, res) => {
  const order = await axios.get(`http://orders:8080/orders/${req.params.id}`);
  res.json(order.data);
});

app.listen(3000);
