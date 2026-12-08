const fastify = require('fastify')({ logger: true });

fastify.register(require('@fastify/jwt'), { secret: process.env.JWT_SECRET });
fastify.register(require('./routes/items'), { prefix: '/api/items' });

fastify.get('/health', async () => ({ ok: true }));

fastify.listen({ port: 3000, host: '0.0.0.0' });
