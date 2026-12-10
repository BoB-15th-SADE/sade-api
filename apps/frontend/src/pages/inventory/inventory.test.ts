import { describe, expect, it } from 'vitest';
import { API_STATUSES, AUTH_SUMMARIES, EXTERNALS, type BaseUrl } from '../../api/types';
import { API_DETAILS, authSummaryOf } from '../../mocks/data';
import { ACCESS_SCOPE, AUTH, baseUrlLook, callsLook, DASH, EXPOSURE_FROM, EXPOSURE_TAG, listLook, METHOD_CLASS, pathPieces, sensitiveLook, SENSITIVE_EMPTY, STATUS, type Look } from './display';
import { nextSort, PAGE_SIZE, readInventoryParams } from './params';
import { stateNote } from './state';
import { inventoryWords } from './words';

describe('Inventory words in Korean (11-11)', () => {
  it('says 게이트웨이 and 외부 노출 in shared sentences, and keeps product names', () => {
    expect(inventoryWords('Gateway를 거침')).toBe('게이트웨이를 거침');
    expect(inventoryWords('외부에서 접근 가능 (Public)')).toBe('외부에서 접근 가능');
    expect(inventoryWords('API 중 하나가 Public이거나')).toBe('API 중 하나가 외부 노출이거나');
    expect(inventoryWords('Spring Cloud Gateway 설정')).toBe('Spring Cloud Gateway 설정');
    expect(inventoryWords('Settings')).toBe('설정');
    expect(inventoryWords('Logs, 호출 31,402회')).toBe('로그, 호출 31,402회');
  });
});

const all: Look[] = [
  ...EXTERNALS.map(v => ACCESS_SCOPE[v]),
  ...AUTH_SUMMARIES.map(v => AUTH[v]),
  ...API_STATUSES.map(v => STATUS[v]),
  ...Object.values(SENSITIVE_EMPTY),
];

describe('Inventory display rules (api.md 3장 v1.6 화면 표기)', () => {
  it('maps contract values to the agreed words', () => {
    expect(EXTERNALS.map(v => ACCESS_SCOPE[v].text)).toEqual(['Public', 'Internal', DASH]);
    expect(AUTH_SUMMARIES.map(v => AUTH[v].text)).toEqual(['Access Rule Found', 'No Auth Declared', 'Mismatch', DASH]);
    expect(API_STATUSES.map(v => STATUS[v].text)).toEqual(['Documented', 'Undocumented', 'Log only', DASH]);
    expect(SENSITIVE_EMPTY).toMatchObject({ analyzed: { text: DASH }, not_analyzed: { text: DASH }, value_unavailable: { text: DASH } });
  });

  it('keeps labels for legacy spec evidence in stored results', () => {
    expect(EXPOSURE_FROM.spec_servers).toBe('server addresses in the spec');
    expect(EXPOSURE_TAG.spec_x_internal).toBe('x-internal');
  });

  it('badges only the values to watch, Shadow and No Auth Declared in red, and never says Unknown', () => {
    expect(all.filter(l => l.tone === 'public').map(l => l.text)).toEqual(['Public']);
    expect(all.filter(l => l.tone === 'danger').map(l => l.text)).toEqual(['No Auth Declared']);
    expect(all.filter(l => l.tone === 'caution').map(l => l.text).sort()).toEqual(['Mismatch', 'Undocumented']);
    expect(all.some(l => /unknown/i.test(l.text))).toBe(false);
  });

  it('in the list: every value is written (normal ones quiet), not knowing is the dash (11-11, #148)', () => {
    const list = (l: Look) => listLook(l)?.text ?? '';
    expect(EXTERNALS.map(v => list(ACCESS_SCOPE[v]))).toEqual(['Public', 'Internal', DASH]);
    expect(AUTH_SUMMARIES.map(v => list(AUTH[v]))).toEqual(['Access Rule Found', 'No Auth Declared', 'Mismatch', DASH]);
    expect(API_STATUSES.map(v => list(STATUS[v]))).toEqual(['Documented', 'Undocumented', 'Log only', DASH]);
    expect(listLook(ACCESS_SCOPE.none)!.tone).toBe('quiet');
    expect(list(SENSITIVE_EMPTY.analyzed)).toBe('');
    expect(list(SENSITIVE_EMPTY.not_analyzed)).toBe(DASH);
    expect(list(SENSITIVE_EMPTY.value_unavailable)).toBe(DASH);
    // The dash keeps its reason for the hover.
    for (const l of all) if (list(l) === DASH) expect(listLook(l)!.hint).toBeTruthy();
  });

  it('explains every dash on hover', () => {
    for (const l of all.filter(x => x.text === DASH)) expect(l.hint).toBeTruthy();
    // Calls (11-11): no call in the logs is 0 either way; the hover tells "no logs for the service" apart.
    expect(callsLook({ calls: 0, last_seen: null, reason: 'not_called' }).text).toBe('0');
    expect(callsLook({ calls: 0, last_seen: null, reason: 'no_logs_for_service' })).toMatchObject({ text: '0' });
    expect(callsLook({ calls: 0, last_seen: null, reason: 'no_logs_for_service' }).hint).toMatch(/No logs/);
    expect(callsLook({ calls: 1234, last_seen: null, reason: 'ok' }).text).toBe('1,234');
    // a log-only API of a repository whose language analysis failed: counted, the hover says why it is not Shadow
    const failed = callsLook({ calls: 3, last_seen: null, reason: 'ok', undetermined: 'language_analysis_failed' });
    expect(failed.text).toBe('3');
    expect(failed.hint).toMatch(/code analysis of this repository failed/);
  });

  it('keeps observed 404/405 attempts visible without inferring Zombie', () => {
    const usage = { calls: 7, last_seen: null, reason: 'route_not_found' as const };
    expect(callsLook(usage)).toMatchObject({ text: '7', hint: 'Listed in the specification. Only 404 or 405 responses were observed.' });
    const note = stateNote({ state: { value: null, scope_status: 'unconfirmed', missing: ['code'], days: null, basis: true },
      sources: { spec: true, code: false, log: true }, usage });
    expect(note?.what).toEqual([['Not in the code'], ['Only 404 or 405 responses were observed.']]);
  });

  it('shows the service log bounds beside an uncalled API', () => {
    const window = { first_seen: '2026-11-01T15:00:00Z', last_seen: '2026-11-01T16:00:00Z' };
    const note = stateNote({ state: { value: 'zombie', missing: [], days: null, basis: true,
      scope_status: 'service_logs', service_log_window: window }, sources: { spec: true, code: true, log: false } });
    expect(note?.what).toContainEqual(['Service logs from {start} to {end}', { start: window.first_seen, end: window.last_seen }]);
  });

  it('keeps two Sensitive labels and one Base URL, and counts the rest', () => {
    const look = sensitiveLook({ sensitive_labels: ['NAME', 'PHONE', 'ADDRESS'], sensitive_state: 'analyzed' });
    expect(look).toEqual({ labels: { shown: ['NAME', 'PHONE'], more: 1, all: ['NAME', 'PHONE', 'ADDRESS'] } });
    expect(sensitiveLook({ sensitive_labels: [], sensitive_state: 'not_analyzed' })).toEqual({ empty: SENSITIVE_EMPTY.not_analyzed });
    const urls: BaseUrl[] = [
      { url: 'https://a.com', from: 'settings', calls: null },
      { url: 'https://b.com', from: 'log', calls: 3 },
    ];
    expect(baseUrlLook(urls)).toEqual({ urls: { shown: ['https://a.com'], more: 1, all: ['https://a.com', 'https://b.com'] } });
    expect('empty' in baseUrlLook([])).toBe(true);
  });
});

describe('methods and paths', () => {
  it('gives the five methods five colours', () => {
    expect(new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].map(m => METHOD_CLASS[m])).size).toBe(5);
  });

  it('cuts a path only after a slash', () => {
    expect(pathPieces('/payments/{paymentId}')).toEqual(['/', 'payments/', '{paymentId}']);
    expect(pathPieces('/payments/{paymentId}').join('')).toBe('/payments/{paymentId}');
    expect(pathPieces('/admin/users/{}/reset-password')).toEqual(['/', 'admin/', 'users/', '{}/', 'reset-password']);
  });
});

describe('Inventory address', () => {
  it('opens with the stored priority sort, 50 rows at a time', () => {
    const { sort, query } = readInventoryParams(new URLSearchParams(''));
    expect(sort).toBe('priority');
    expect(query).toMatchObject({ sort: 'priority', limit: PAGE_SIZE });
    expect(PAGE_SIZE).toBe(50);
  });

  it('reads list filters, drops unknown values and keeps old tab links working', () => {
    const { filters, query } = readInventoryParams(new URLSearchParams('external=public,bogus&auth=none&sensitive=true&sort=-calls&tab=shadow'));
    expect(filters).toMatchObject({ external: ['public'], auth: ['none'], sensitive: true, state: ['shadow'], status: [] });
    expect(query).toMatchObject({ external: ['public'], auth: ['none'], sensitive: true, state: ['shadow'], sort: '-calls' });
    expect(readInventoryParams(new URLSearchParams('tab=sensitive')).filters.sensitive).toBe(true);
    expect(readInventoryParams(new URLSearchParams('sort=nonsense')).sort).toBe('priority');
  });

  it('sorts a column on the first click and reverses on the second', () => {
    expect(nextSort('path', 'external')).toBe('external');
    expect(nextSort('external', 'external')).toBe('-external');
    expect(nextSort('-external', 'external')).toBe('external');
  });
});

describe('fake data follows the v1.6 rules', () => {
  it('summarises auth from code and spec (mapping_rules.md 7장)', () => {
    expect(authSummaryOf('declared', 'not_declared')).toBe('mismatch');
    expect(authSummaryOf('declared', 'unknown')).toBe('required');
    expect(authSummaryOf('not_declared', 'not_declared')).toBe('none');
    expect(authSummaryOf('unknown', 'unknown')).toBe('unknown');
  });

  it('keeps server names without ports, and Base URLs without ports, paths or IPs', () => {
    for (const a of API_DETAILS) {
      for (const h of a.hosts) expect(h).not.toMatch(/:\d+$/);
      for (const b of a.base_urls) {
        expect(b.url).toMatch(/^(https?:\/\/)?[a-z0-9.-]+\.[a-z]+$/);
        expect(b.url).not.toMatch(/^(https?:\/\/)?\d+\.\d+\.\d+\.\d+$/);
      }
      for (const x of a.external_paths) expect(x.path).not.toBe(a.path_template);
      expect(a.access.scope).toBeNull();
    }
  });
});
