require('dotenv').config();
const http = require('http');
const express = require('express');
const { Server } = require('socket.io');

const healthRoute = require('./routes/health');
const webhookRoute = require('./routes/webhook');
const { createRedisSubscriber } = require('./queue/redisSubscriber');
const { registerSocketHandlers } = require('./websocket/socketHandlers');

const app = express();
app.use(express.json());
app.use('/health', healthRoute);
app.use('/webhooks', webhookRoute);

const server = http.createServer(app);
const io = new Server(server, {
  cors: { origin: (process.env.NODE_CORS_ORIGIN || '*').split(',').map((origin) => origin.trim()) },
});

registerSocketHandlers(io);

// Subscribes to the "jobs" and "applications" Redis channels that Laravel
// broadcasts domain events on, and relays them to connected WebSocket
// clients + the notification queue.
const redisSubscriber = process.env.NODE_ENV === 'test' ? null : createRedisSubscriber(io);

const PORT = process.env.NODE_PORT || 4000;
if (process.env.NODE_ENV !== 'test') {
  server.listen(PORT, () => {
    // eslint-disable-next-line no-console
    console.log(`DevBoard notification service listening on port ${PORT}`);
  });
}

module.exports = { app, server, io, redisSubscriber };
