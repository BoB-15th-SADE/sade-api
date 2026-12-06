module.exports = async function items(fastify) {
  fastify.get('/:id', { onRequest: [fastify.jwtVerify] }, async (request) => {
    return { id: request.params.id };
  });

  fastify.post('/', async (request, reply) => {
    const { email } = request.body;
    request.log.info({ email }, 'new item owner');
    reply.code(201);
    return { ok: true };
  });
};
