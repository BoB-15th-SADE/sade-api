const express = require('express');
const axios = require('axios');

const app = express();

app.get('/items', (req, res) => res.json([]));

app.get('/featured', async (req, res) => {
  const items = await axios.get('http://shop-api:3000/items');
  res.json(items.data);
});

app.listen(3000);
