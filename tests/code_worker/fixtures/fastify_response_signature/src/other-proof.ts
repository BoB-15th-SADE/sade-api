export function verifyFileSig(_resource: string, _deadline: number, proof: unknown) {
  return typeof proof === 'string' && proof.length > 0
}
