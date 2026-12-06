const express = require('express');
const axios = require('axios');

const app = express();

app.post('/jobs/members/:id', async (req, res) => {
  const member = await axios.get(`http://members:8081/members/${req.params.id}`);
  res.json(member.data);
});

app.listen(4000);
