const express = require('express');
const next = require('next');
const nextApp = next({ dev: false });
const handle = nextApp.getRequestHandler();
nextApp.prepare().then(() => {
  const server = express();
  server.get('/healthz', (req, res) => res.json({ ok: true }));
  server.all('*', (req, res) => handle(req, res));
  server.listen(3000);
});
