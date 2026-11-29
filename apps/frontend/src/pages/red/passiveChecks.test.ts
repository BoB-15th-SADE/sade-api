import { describe, expect, it } from 'vitest';
import { evaluatePassiveChecks, parsePassiveSample, passiveCategories, type PassiveSampleInput } from './passiveChecks';

function check(headers: string, ids: readonly string[], overrides: Partial<PassiveSampleInput> = {}) {
  const parsed = parsePassiveSample({ status: '200', transport: 'https', headers, ...overrides });
  if (!parsed.ok) throw new Error(parsed.messageEn);
  return evaluatePassiveChecks(parsed.sample, ids);
}

describe('passive response evidence', () => {
  it('validates CRLF response blocks and reports errors without reflecting input', () => {
    const headers = 'HTTP/2 403\r\nServer: test\r\n\r\n';
    expect(parsePassiveSample({ status: '403', transport: 'https', headers }).ok).toBe(true);
    expect(parsePassiveSample({ status: '200', transport: 'https', headers })).toMatchObject({ ok: false, field: 'status' });
    const bad = parsePassiveSample({ status: '200', transport: 'http',
      headers: 'Server: test\n\nprivate-body-value: private' });
    expect(bad).toMatchObject({ ok: false, field: 'headers' });
    expect(JSON.stringify(bad)).not.toContain('private-body-value');
  });

  it('evaluates only chosen unique checks and omits raw header data from results', () => {
    const results = check('Set-Cookie: sample-secret\nServer: acme-private/3.2.1',
      ['server-version', 'server-version', 'unrecognized']);
    expect(results).toEqual([expect.objectContaining({ id: 'server-version', status: 'review' })]);
    expect(JSON.stringify(results)).not.toMatch(/sample-secret|acme-private|3\.2\.1/);
  });

  it('treats a single specific origin as inconclusive and explains wildcard credentials correctly', () => {
    const origin = 'Access-Control-Allow-Origin: ';
    const ids = ['cors-origin', 'cors-credentials'];
    expect(check(origin + 'https://example.test', ids).map(result => result.status)).toEqual(['inconclusive', 'pass']);
    const wildcard = check(origin + '*\nAccess-Control-Allow-Credentials: true', ids);
    expect(wildcard.map(result => result.status)).toEqual(['review', 'review']);
    expect(wildcard[1]?.evidenceEn).toContain('Browsers reject');
    expect(check(origin + 'https://one.example.test\n' + origin + 'https://two.example.test', ids)[0]?.status).toBe('review');
  });

  it('marks document policies out of scope for JSON and distinguishes report-only CSP', () => {
    const ids = ['csp', 'frame-protection'];
    expect(check('Content-Type: application/json', ids).map(result => result.status)).toEqual(['not-applicable', 'not-applicable']);
    const html = 'Content-Type: text/html; charset=UTF-8\n';
    expect(check(html + "Content-Security-Policy-Report-Only: default-src 'self'\nX-Frame-Options: DENY", ids)
      .map(result => result.status)).toEqual(['review', 'pass']);
    expect(check(html + "Content-Security-Policy: default-src 'self'; frame-ancestors *\nX-Frame-Options: DENY", ids)
      .map(result => result.status)).toEqual(['pass', 'review']);
    expect(check(html + "Content-Security-Policy: default-src 'none'; frame-ancestors 'none'", ids)
      .map(result => result.status)).toEqual(['pass', 'pass']);
  });

  it('does not infer an HSTS policy from HTTP or missing metadata, and detects duplicate directives', () => {
    const header = 'Strict-Transport-Security: max-age=86400';
    expect(check(header, ['hsts'], { transport: 'http' })[0]?.status).toBe('not-applicable');
    expect(check(header, ['hsts'], { transport: 'unknown' })[0]?.status).toBe('inconclusive');
    expect(check(header, ['hsts'])[0]?.status).toBe('pass');
    expect(check(header + '; max-age=0', ['hsts'])[0]?.status).toBe('review');
    expect(check('Strict-Transport-Security: max-age=0', ['hsts'])[0]?.status).toBe('review');
    const all = passiveCategories.flatMap(category => category.checks.map(rule => rule.id));
    expect(check('', all).map(result => result.status)).toEqual(all.map(() => 'inconclusive'));
  });

  it('only inspects advertised methods and flags missing method evidence separately', () => {
    const [id] = ['advertised-methods'];
    expect(check('Allow: GET, POST, TRACE', [id])[0]?.status).toBe('review');
    expect(check('Allow: GET, POST', [id])[0]?.status).toBe('pass');
    expect(check('Content-Type: application/json', [id])[0]?.status).toBe('inconclusive');
    expect(check('Content-Type: application/json', ['content-type', 'content-type-options'], { status: '204' })
      .map(result => result.status)).toEqual(['not-applicable', 'review']);
  });
});
