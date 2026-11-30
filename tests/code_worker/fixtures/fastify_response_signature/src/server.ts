import Fastify from 'fastify'
import { verifyFileSig, verifyWebhook } from './proof'
import { verifyFileSig as checkTextShape } from './other-proof'

const app = Fastify()
const preferPlain = true
const selectRaw = false

app.get('/qa/media-two', async (req, reply) => {
  const format = req.query.scalable ? 'image/svg+xml' : 'image/png'
  return reply.header('Content-Type', format).send(Buffer.from([65, 66]))
})

app.get('/qa/media-partial', async (req, reply) => {
  const format = req.query.print ? 'application/pdf' : req.query.runtimeType
  return reply.type(format).send(Buffer.from([65]))
})

app.get('/qa/media-static', async (_req, reply) =>
  reply.type(preferPlain ? 'text/plain' : 'image/jpeg').send('fixture'))

app.get('/qa/media-dead-dynamic', async (req, reply) =>
  reply.header('Content-Type', selectRaw ? req.query.runtimeType : 'application/pdf').send(Buffer.from([65])))

app.get('/qa/signed-download/:id', async (req, reply) => {
  const expiry = Number(req.query.exp)
  if (!verifyFileSig(req.params.id, expiry, req.query.sig)) {
    return reply.code(403).send({ error: 'invalid-proof' })
  }
  return reply.type('application/octet-stream').send(Buffer.from([65]))
})

app.post('/qa/signed-webhook', async (req, reply) => {
  const raw = typeof req.body === 'string' ? req.body : ''
  if (!verifyWebhook(raw, req.headers)) {
    return reply.code(401).send({ error: 'invalid-proof' })
  }
  return { accepted: true }
})

app.get('/qa/same-name/:id', async (req, reply) => {
  if (!checkTextShape(req.params.id, Number(req.query.exp), req.query.sig)) {
    return reply.code(403).send({ error: 'empty-input' })
  }
  return { display: true }
})

app.post('/qa/signature-audit-only', async (req) => {
  const raw = typeof req.body === 'string' ? req.body : ''
  const valid = verifyWebhook(raw, req.headers)
  if (!valid) req.log.info('fixture observation')
  return { accepted: true }
})

app.register(async (privateScope) => {
  privateScope.addHook('preHandler', async (req, reply) => {
    if (!verifyFileSig('scoped', Number(req.query.exp), req.query.sig)) {
      return reply.code(403).send({ error: 'invalid-proof' })
    }
  })
  privateScope.get('/qa/signature-scoped', async () => ({ accepted: true }))
})

app.get('/qa/signature-neighbor', async () => ({ display: true }))
app.listen({ port: 3105 })
