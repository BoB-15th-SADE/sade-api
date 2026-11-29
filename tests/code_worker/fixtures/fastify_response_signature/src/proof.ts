import { createHmac, timingSafeEqual } from 'node:crypto'

function checkProof(payload: string, supplied: unknown): boolean {
  const key = process.env.SIGNING_SECRET
  if (!key || typeof supplied !== 'string') return false
  const received = Buffer.from(supplied, 'hex')
  const expected = createHmac('sha256', key).update(payload).digest()
  return received.length === expected.length && timingSafeEqual(received, expected)
}

export function verifyFileSig(resource: string, deadline: number, proof: unknown) {
  return Number.isFinite(deadline)
    && deadline > Math.floor(Date.now() / 1000)
    && checkProof(`${resource}:${deadline}`, proof)
}

export function verifyWebhook(raw: string, headers: Record<string, unknown>) {
  return checkProof(raw, headers['x-qa-webhook-signature'])
}
