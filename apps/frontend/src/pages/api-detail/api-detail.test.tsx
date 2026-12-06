import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { http, HttpResponse } from 'msw/http';
import { describe, expect, it } from 'vitest';
import type { ApiDetail } from '../../api/types';
import { API_DETAILS } from '../../mocks/data';
import { server } from '../../test/setup';
import { recordRequests, renderApp } from '../../test/render';
import { fieldGroups, logOnlyLabels } from './fields';
import { apiFindings, SHOW_DECLARED_AUTH } from './findings';

// Declared auth is hidden for now (11-11); its tests run again when it is turned back on.
const authIt = SHOW_DECLARED_AUTH ? it : it.skip;

const api = (path: string, method?: string) => API_DETAILS.find(a => a.path_template === path && (!method || a.method === method))!;
const valueOf = (section: HTMLElement, label: string) => within(section).getByText(label).nextElementSibling as HTMLElement;
const keys = (a: ApiDetail) => apiFindings(a).map(f => f.key);
const publicApi = (path: string, method?: string): ApiDetail => ({ ...api(path, method), access_scope: 'public' });

describe('findings', () => {
  authIt('names each risk once, the worst first, then what could not be checked', () => {
    // Public and no auth together are one finding, not two.
    expect(keys(publicApi('/api/members/signup'))).toEqual(['public_no_auth', 'sensitive']);
    expect(keys({ ...api('/internal/debug/cache'), access_scope: 'internal' })).toEqual(['shadow', 'auth_unknown', 'sensitive_unknown']);
    expect(keys(api('/payments/{paymentId}/refund'))).toEqual(['auth_mismatch', 'scope_unknown']);
    expect(keys(publicApi('/admin/users'))).toEqual(['public', 'bypass', 'auth_unknown', 'sensitive_unknown']);
    expect(keys(publicApi('/api/orders', 'POST'))).toEqual(['sensitive', 'public', 'field_mismatch']);
    expect(keys(publicApi('/api/members/me'))).toEqual(['sensitive', 'public', 'undocumented']);
  });

  it('leaves declared auth out while it is hidden and shows the Public classification', () => {
    expect(SHOW_DECLARED_AUTH).toBe(false);
    expect(keys(publicApi('/api/members/signup'))).toEqual(['sensitive', 'public', 'zombie']);
    expect(keys({ ...api('/internal/debug/cache'), access_scope: 'internal' })).toEqual(['shadow', 'sensitive_unknown']);
    expect(keys(api('/payments/{paymentId}/refund'))).toEqual(['scope_unknown']);
    expect(keys(publicApi('/admin/users'))).toEqual(['public', 'bypass', 'sensitive_unknown']);
    expect(keys(publicApi('/api/orders', 'POST'))).toEqual(['sensitive', 'public', 'field_mismatch']);
  });

  it('reports recorded classification fields without inventing a log source', () => {
    const signup = apiFindings(api('/api/members/signup')).find(f => f.key === 'sensitive')!;
    expect(signup.vars).toEqual({ labels: 'EMAIL, PHONE, NAME', fields: 'email, phone, name' });
    const logsOnly = apiFindings({ ...api('/api/cart'), sensitive_labels: ['EMAIL'] }).find(f => f.key === 'sensitive')!;
    expect(logsOnly.detail).toMatch(/^Classification labels are recorded/);
  });

  it('returns no review signals for the collected internal, documented API', () => {
    const quiet = { ...api('/api/cart'), external: 'none' } as const;
    expect(keys(quiet)).toEqual([]);
  });

  it('reports classification and gateway inference without claiming a value transfer or request bypass', () => {
    const classified = { ...publicApi('/api/cart'), external: 'none', exposure: 'partner',
      gateway_bypass: true, sensitive_labels: ['EMAIL'], fields: [] } satisfies ApiDetail;
    const signals = apiFindings(classified);
    expect(signals.find(f => f.key === 'sensitive')!.detail).toBe('Classification labels are recorded without field attribution. Runtime value transfer is not verified.');
    expect(signals.find(f => f.key === 'public')!.title).toBe('Public access classification');
    expect(signals.find(f => f.key === 'bypass')!.detail).toBe('Stored gateway classification may reflect service-level inference. Direct request bypass is not verified.');
    expect(signals.map(f => f.title).join(' ')).not.toMatch(/Handles|Skips|Reachable/);
  });

  it('keeps a legacy public flag out of the Public finding when the final scope is missing or Partner', () => {
    const legacy = { ...api('/api/cart'), external: 'public', reachable: true, access_scope: undefined } satisfies ApiDetail;
    expect(keys(legacy)).toEqual(['scope_unknown']);
    expect(keys({ ...legacy, access_scope: 'partner' })).toEqual([]);
  });

  authIt.each(['internal', 'public'] as const)('describes available declarations when code auth is unknown (%s)', access_scope => {
    const source = api('/api/cart');
    const findings = apiFindings({ ...source, access_scope, access: { ...source.access,
      auth: { code: 'unknown', spec: 'not_declared', log: 'unknown' }, auth_summary: 'none' } });
    const finding = findings.find(f => f.key === (access_scope === 'public' ? 'public_no_auth' : 'no_auth'))!;
    expect(finding.title).toBe(access_scope === 'public' ? 'Reachable from outside with no auth declared' : 'No Auth Declared');
    expect(finding.detail).toBe('Available declarations specify no authentication requirement. Runtime access is not verified.');
  });
});

describe('API details', () => {
  it('shows a library mapping with its archive and unverified build revision', async () => {
    const source = api('/api/orders', 'POST');
    const target = {
      ...source,
      code: {
        ...source.code!,
        library: { archive: 'BOOT-INF/lib/catalog-1.0.jar', handler: 'sample.LibraryController#list', revision_match: 'different' },
      },
    } satisfies ApiDetail;
    server.use(http.get(`/api/v1/apis/${target.api_ref}`, () => HttpResponse.json(target)));
    renderApp(`/apis/${target.api_ref}`, { lang: 'ko' });
    const info = (await screen.findByRole('heading', { name: '기본 정보' })).closest('section')!;
    expect(valueOf(info, '라이브러리 API')).toHaveTextContent('BOOT-INF/lib/catalog-1.0.jar');
    expect(valueOf(info, '라이브러리 API')).toHaveTextContent('빌드와 스캔이 같은 커밋인지 확인이 필요해요.');
  });

  it('shows possible personal data flow and gaps in the analysis', async () => {
    const source = api('/api/orders', 'POST');
    const target = {
      ...source,
      code: {
        ...source.code!,
        privacy_taint: {
          status: 'partial',
          unresolved: ['call_target_unresolved'],
          findings: [{
            source: { field: 'emailContact', file: 'src/OrderController.java', line: 42 },
            sink: { kind: 'log', file: 'src/OrderService.java', line: 61, call: 'log.info' },
            via: [],
          }, ...[30, 12].map(line => ({
            source: { field: 'emailContact', file: 'src/OrderController.java', line: 42 },
            sink: { kind: 'database' as const, file: 'src/OrderCache.java', line, operation: 'write', repository: 'redis' },
            via: [],
          }))],
        },
      },
    } satisfies ApiDetail;
    server.use(http.get(`/api/v1/apis/${target.api_ref}`, () => HttpResponse.json(target)));
    renderApp(`/apis/${target.api_ref}`, { lang: 'ko' });
    const info = (await screen.findByRole('heading', { name: '기본 정보' })).closest('section')!;
    const evidence = valueOf(info, '개인정보 흐름');
    const lines = within(evidence).getAllByRole('listitem').filter(li => li.parentElement?.parentElement === evidence);
    expect(lines).toHaveLength(2);
    // One line per place, no count after it: the first code line and how many more, the rest folded.
    expect(lines[0]!.firstElementChild).toHaveTextContent(/^emailContact 값을 Redis에 저장$/);
    expect(lines[0]).not.toHaveTextContent('코드');
    expect(within(lines[0]!).getByText('src/OrderCache.java:12 외 1곳').tagName).toBe('SUMMARY');
    expect(lines[0]!.querySelector('details')).not.toHaveAttribute('open');
    expect(lines[0]).toHaveTextContent('src/OrderCache.java:30');
    expect(lines[1]).toHaveTextContent('emailContact 값을 로그에 기록 (log.info)');
    expect(lines[1]).toHaveTextContent('src/OrderService.java:61');
    expect(lines[1]!.querySelector('details')).toBeNull();
    expect(evidence).toHaveTextContent('일부 전달 경로 추가 확인 필요');
  });

  it.each([
    ['complete', '확인 범위에서 개인정보 흐름 없음'],
    ['not_analyzed', '추적하지 않음: 지원하는 개인정보 입력이 없거나 아직 이 프레임워크는 추적하지 않습니다. 없다는 판정이 아닙니다.'],
  ] as const)('shows an empty privacy result as %s and identifies the matching deployment logs', async (status, text) => {
    const source = api('/api/orders', 'POST');
    const target = { ...source, code: { ...source.code!, privacy_taint: { status, findings: [], unresolved: [] },
      library: { archive: 'BOOT-INF/lib/catalog-1.0.jar', handler: 'sample.LibraryController#list', revision_match: 'match',
        build_sha256: 'a'.repeat(64), captures: [{ profile: 'test-profile', deployment_version: 'release-2', environment: 'test',
          mappings_sha256: 'b'.repeat(64), observation: { log_entries: 2, first_seen: '2026-01-01T00:00:00Z', last_seen: '2026-01-01T00:05:00Z' } }] } } } satisfies ApiDetail;
    server.use(http.get(`/api/v1/apis/${target.api_ref}`, () => HttpResponse.json(target)));
    renderApp(`/apis/${target.api_ref}`, { lang: 'ko' });
    const info = (await screen.findByRole('heading', { name: '기본 정보' })).closest('section')!;
    expect(valueOf(info, '개인정보 흐름')).toHaveTextContent(text);
    expect(valueOf(info, '라이브러리 API')).toHaveTextContent('test-profile, test, release-2');
    expect(valueOf(info, '라이브러리 API')).toHaveTextContent('배포 태그가 일치하는 로그 2');
  });

  it('marks a query name seen only in logs without showing its value', async () => {
    const source = api('/api/cart');
    const queryField = { ...source.fields[0]!, direction: 'request' as const, part: 'query' as const,
      field_path: ['sort'], name: 'sort', type: 'unknown' as const, status_code: null, mime_type: null,
      in: { code: false, spec: false, log: true }, sensitive_from: { code: false, spec: false, log: false } };
    const target = { ...source, fields: [queryField] } satisfies ApiDetail;
    server.use(http.get(`/api/v1/apis/${target.api_ref}`, () => HttpResponse.json(target)));
    renderApp(`/apis/${target.api_ref}?tab=fields`, { lang: 'ko' });
    const table = await screen.findByRole('table', { name: '요청' });
    expect(within(table).getByText('로그에서만 발견')).toBeInTheDocument();
    expect(table).toHaveTextContent('sort');
    expect(table).not.toHaveTextContent('secret-value');
  });

  authIt.each(['en', 'ko'] as const)('renders available declaration evidence without asserting runtime authentication (%s)', async lang => {
    const source = api('/api/cart');
    const target = { ...source, external: 'none', access: { ...source.access,
      auth: { code: 'unknown', spec: 'not_declared', log: 'unknown' }, auth_summary: 'none' } } satisfies ApiDetail;
    server.use(http.get(`/api/v1/apis/${target.api_ref}`, () => HttpResponse.json(target)));
    const { container } = renderApp(`/apis/${target.api_ref}`, { lang });
    await screen.findByText(lang === 'ko'
      ? '확인된 선언에 인증 요구가 없습니다. 실제 접근 허용 여부를 검증한 것은 아닙니다.'
      : 'Available declarations specify no authentication requirement. Runtime access is not verified.');
    expect(screen.getAllByText(lang === 'ko' ? '인증 요구 선언 없음' : 'No Auth Declared').length).toBeGreaterThan(0);
    expect(container.textContent).not.toContain('Unauthenticated');
  });

  it('opens on the key facts, then the points to check, in the order a reviewer decides', async () => {
    const signup = publicApi('/api/members/signup');
    server.use(http.get(`/api/v1/apis/${signup.api_ref}`, () => HttpResponse.json(signup)));
    renderApp(`/apis/${signup.api_ref}`);
    const findings = await screen.findByRole('list', { name: 'Points to Check' });
    const items = within(findings).getAllByRole('listitem');
    expect(items.map(li => li.getAttribute('data-finding'))).toEqual(['sensitive', 'public', 'zombie']);
    expect(items[0]).toHaveTextContent('Sensitive labels recorded: EMAIL, PHONE, NAME');
    expect(items[1]).toHaveTextContent('Public access classification');
    expect(items[2]).toHaveTextContent('No call in the logs (Zombie)');
    const facts = screen.getByLabelText('Key Facts');
    expect([...facts.querySelectorAll('[data-fact]')].map(f => f.getAttribute('data-fact'))).toEqual(['Management Priority', 'Access Scope', 'Sensitive Data', 'Calls', 'State']);
    expect(facts.querySelector('[data-fact="State"] [data-api-state]')).toHaveAttribute('data-api-state', 'zombie');
    // Declared Auth is hidden for now (11-11).
    expect(screen.getAllByRole('heading', { level: 2 }).map(h => h.textContent)).toEqual([
      'Points to Check',
      'Basic Info',
    ]);
    expect(screen.getAllByRole('tab').map(t => t.textContent?.replace(/\d+$/, ''))).toEqual(['Summary', 'Fields', 'Priority Evidence']);
  });

  it.each([
    ['not_called', 'not_called', '호출 없음'],
    ['no_logs_for_service', 'no_logs_for_service', '서비스 로그 없음'],
  ] as const)('shows when the API was first found in Basic Info and says why there is no call count: %s', async (_name, reason, shown) => {
    const source = api('/api/cart');
    const target = {
      ...source,
      usage: { ...source.usage, calls: 0, first_seen: null, last_seen: null, status_counts: {}, reason },
      history: { first_found_at: '2026-09-01T00:00:00.000Z', last_found_at: '2026-11-11T00:00:00.000Z', first_called_at: null, last_call: 'unknown', last_called_at: null },
    } satisfies ApiDetail;
    server.use(http.get(`/api/v1/apis/${target.api_ref}`, () => HttpResponse.json(target)));
    renderApp(`/apis/${target.api_ref}`, { lang: 'ko' });
    const info = (await screen.findByRole('heading', { name: '기본 정보' })).closest('section')!;
    expect(valueOf(info, 'SADE 최초 발견')).toHaveTextContent('2026-09-01');
    expect(screen.getByLabelText('핵심 정보').querySelector('[data-fact="Calls"]')).toHaveTextContent(shown);
    // Never a fake 0 or 1970.
    expect(info.textContent).not.toMatch(/1970/);
  });

  it('leaves out the First Found row when the API was found before the history was kept', async () => {
    const source = api('/api/cart');
    const target = { ...source, history: { ...source.history, first_found_at: null, last_found_at: null } } satisfies ApiDetail;
    server.use(http.get(`/api/v1/apis/${target.api_ref}`, () => HttpResponse.json(target)));
    renderApp(`/apis/${target.api_ref}`);
    const info = (await screen.findByRole('heading', { name: 'Basic Info' })).closest('section')!;
    expect(within(info).queryByText('First found by SADE')).toBeNull();
  });

  it('keeps the absence of review signals distinct from safety', async () => {
    const quiet = { ...api('/api/cart'), external: 'none' };
    server.use(http.get(`/api/v1/apis/${quiet.api_ref}`, () => HttpResponse.json(quiet)));
    renderApp(`/apis/${quiet.api_ref}`);
    expect(await screen.findByText('Nothing to check was found')).toBeInTheDocument();
    expect(screen.queryByText('No risks found')).toBeNull();
    expect(screen.queryByText('No confirmed review signals')).toBeNull();
    expect(screen.queryByText('Review is limited to collected declarations, access scope and spec comparisons. Runtime behavior is not verified.')).toBeNull();
  });

  it('folds what could not be checked under a count, next to the empty state', async () => {
    const unknown = { ...api('/api/cart'), access_scope: 'unknown', external: 'public' } satisfies ApiDetail;
    server.use(http.get(`/api/v1/apis/${unknown.api_ref}`, () => HttpResponse.json(unknown)));
    renderApp(`/apis/${unknown.api_ref}`);
    await screen.findByText('Nothing to check was found');
    const notChecked = screen.getByRole('list', { name: 'Not Checked' });
    expect(notChecked).toHaveTextContent('Access scope is unconfirmed.');
    const fold = notChecked.closest('details')!;
    expect(fold).not.toHaveAttribute('open');
    expect(within(fold).getByText(/^Could not check \d+$/)).toBeInTheDocument();
  });

  it('localizes the points to check and shows the key facts and Fields tab in Korean', async () => {
    renderApp(`/apis/${api('/api/members/signup').api_ref}`, { lang: 'ko' });
    expect(await screen.findByRole('heading', { level: 2, name: '확인할 점' })).toBeInTheDocument();
    expect(screen.getByRole('list', { name: '확인할 점' })).toHaveTextContent('기록된 민감정보 분류: EMAIL, PHONE, NAME');
    expect(screen.getByLabelText('핵심 정보')).toBeInTheDocument();
    expect(screen.getAllByRole('tab')).toHaveLength(3);
  });

  it('splits fields into request and one table per response status code, the part as a column (11-11)', async () => {
    const orders = api('/api/orders', 'POST');
    const request = fieldGroups(orders.fields.filter(f => f.direction === 'request')).map(g => g.part);
    expect(request).toEqual(['header', 'body']);
    renderApp(`/apis/${orders.api_ref}?tab=fields`);
    const req = await screen.findByRole('table', { name: 'Request' });
    const res = screen.getByRole('table', { name: 'Response 201' });
    // No group rows: every field is one row, headers before the body.
    expect(req.querySelector('[data-group]')).toBeNull();
    const parts = [...req.querySelectorAll('tbody tr')].map(r => r.getAttribute('data-part'));
    expect(parts).toEqual([...parts].sort((a, b) => (a === 'header' ? -1 : 0) - (b === 'header' ? -1 : 0)));
    expect(parts.length).toBe(orders.fields.filter(f => f.direction === 'request').length);
    expect(within(res).getAllByRole('row').length).toBe(1 + orders.fields.filter(f => f.direction === 'response').length);
  });

  it('lists each sensitive field under the Fields tab with its place and labels, without match columns (11-11)', async () => {
    const signup = api('/api/members/signup');
    renderApp(`/apis/${signup.api_ref}?tab=fields`);
    const table = await screen.findByRole('table', { name: 'Sensitive Fields' });
    const rows = within(table).getAllByRole('row').slice(1);
    expect(rows.map(r => r.getAttribute('data-sensitive-field'))).toEqual(['email', 'phone', 'name']);
    for (const r of rows) {
      expect(r).toHaveTextContent(/^Response 200 Body/);
      expect(r.querySelector('[data-match]')).toBeNull();
    }
    expect(rows[0]).toHaveTextContent('EMAIL');
    expect(within(table).queryByText('Name Match')).toBeNull();
    expect(within(table).queryByText('Value Match')).toBeNull();
  });

  it('lists labels only logs saw apart, since their field is not known', () => {
    const cart = api('/api/cart');
    expect(logOnlyLabels({ ...cart, sensitive_labels: ['EMAIL'] })).toEqual(['EMAIL']);
    expect(logOnlyLabels(api('/api/members/signup'))).toEqual([]);
  });
});

describe('Inventory side panel', () => {
  it('opens the picked API over the list, with every tab of API details and Full Screen', async () => {
    const signup = publicApi('/api/members/signup');
    server.use(http.get(`/api/v1/apis/${signup.api_ref}`, () => HttpResponse.json(signup)));
    renderApp('/inventory');
    const table = (await screen.findByRole('table'));
    await waitFor(() => expect(table.querySelectorAll('tbody tr:not([data-pad])')).toHaveLength(10));
    fireEvent.change(screen.getByRole('searchbox'), { target: { value: 'signup' } });
    const path = await screen.findByText('signup');
    const row = path.closest('tr')!;
    const listHeads = () => within(table).getAllByRole('columnheader').map(h => h.textContent);
    const columns = listHeads();
    fireEvent.click(row);
    const panel = await screen.findByRole('complementary', { name: 'API Details' });
    expect(await within(panel).findByText('Public access classification')).toBeInTheDocument();
    expect(within(panel).getByRole('link', { name: 'Full Screen' })).toHaveAttribute('href', `/apis/${signup.api_ref}?run_id=run-20261106-0900`);
    // The same tabs and sections as API details (11-11).
    expect(within(panel).getAllByRole('tab').map(t => t.textContent?.replace(/\d+$/, ''))).toEqual(['Summary', 'Fields', 'Priority Evidence']);
    expect(within(panel).getAllByRole('heading', { level: 2 }).map(h => h.textContent)).toEqual(['Points to Check', 'Basic Info']);
    expect(row).toHaveAttribute('aria-selected', 'true');
    // The panel lies over the list, which keeps every column.
    expect(listHeads()).toEqual(columns);
    // The list shows no summary line under the path.
    expect(row).not.toHaveTextContent('Sign up');
    fireEvent.keyDown(window, { key: 'Escape' });
    await waitFor(() => expect(screen.queryByRole('complementary', { name: 'API Details' })).toBeNull());
  });

  it('shows the spec differences in the panel itself, and no Declared Auth', async () => {
    const orders = api('/api/orders', 'POST');
    renderApp(`/inventory?api=${orders.api_ref}`);
    const panel = await screen.findByRole('complementary', { name: 'API Details' });
    const spec = (await within(panel).findByRole('heading', { name: 'Spec Match' })).closest('section')!;
    expect(within(spec).getAllByRole('row')).toHaveLength(1 + orders.mismatch!.length);
    expect(within(panel).queryByText('Declared Auth')).toBeNull();
  });

  it('shows a conditional registration and keeps the version selector linked to its handler', async () => {
    const target = structuredClone(api('/api/members/signup'));
    target.code!.registration_chains = [{ repo: 'examples/catalog', commit: '123456789',
      sites: [{ kind: 'application', file: 'src/main.ts', line: 14, condition: 'NODE_ENV=test' }] }];
    target.code!.request_versions = [{ kind: 'header', header: 'X-Version', key: null, value: '2',
      state: 'exact', file: 'src/v2.ts', line: 8, handler: 'Catalog.list' }];
    server.use(http.get(`/api/v1/apis/${target.api_ref}`, () => HttpResponse.json(target)));
    renderApp(`/apis/${target.api_ref}`);
    const summary = (await screen.findByText('Conditional registration')).closest('summary')!;
    fireEvent.click(summary);
    expect(screen.getByText('NODE_ENV=test')).toBeVisible();
    expect(screen.getByText('X-Version: 2').closest('li')).toHaveTextContent('Catalog.list (src/v2.ts:8)');
  });

  it('shows the confirmed owner, where it came from, and the last editor in Basic Info', async () => {
    const source = api('/api/orders', 'POST');
    const first = { author_login: 'alice', commit: 'a'.repeat(40), at: '2024-03-14T00:00:00Z' };
    const last = { author_login: 'bob', commit: 'b'.repeat(40), at: '2024-11-10T00:00:00Z' };
    const target = { ...source, code: { ...source.code!, repo: 'acme/shop', url: 'https://github.com/acme/shop',
      owner_candidates: [{ handle: '@org/payment-team', source_file: '.github/CODEOWNERS',
        pattern: '/services/payment/', line: 4 }], first_change: first, last_change: last },
      owner_assignment: { owners: ['@org/payment-team'], source: 'codeowners', version: 1, updated_at: null } } satisfies ApiDetail;
    server.use(http.get(`/api/v1/apis/${target.api_ref}`, () => HttpResponse.json(target)));
    renderApp(`/inventory?api=${target.api_ref}`, { lang: 'ko' });
    const panel = await screen.findByRole('complementary', { name: 'API 상세' });
    const info = (await within(panel).findByRole('heading', { name: '기본 정보' })).closest('section')!;
    expect(valueOf(info, '담당자')).toHaveTextContent('@org/payment-team');
    expect(valueOf(info, '담당자')).toHaveTextContent('CODEOWNERS에서 자동 지정');
    expect(valueOf(info, '최근 수정자')).toHaveTextContent('@bob');
    expect(valueOf(info, '최근 수정자')).toHaveTextContent('2024. 11. 10.');
  });

  it('changes an automatic owner and can return to CODEOWNERS', async () => {
    const target = api('/api/orders', 'POST');
    renderApp(`/inventory?api=${target.api_ref}`, { lang: 'ko' });
    const panel = await screen.findByRole('complementary', { name: 'API 상세' });
    fireEvent.click(await within(panel).findByRole('button', { name: '담당자 변경' }));
    fireEvent.change(within(panel).getByLabelText('담당자 계정 (쉼표로 구분)'), { target: { value: '@person' } });
    fireEvent.click(within(panel).getByRole('button', { name: '저장' }));
    await waitFor(() => expect(panel).toHaveTextContent('수동 변경'));
    expect(panel).toHaveTextContent('@person');

    fireEvent.click(within(panel).getByRole('button', { name: '담당자 변경' }));
    fireEvent.click(within(panel).getByRole('button', { name: '자동 담당자로 되돌리기' }));
    await waitFor(() => expect(panel).toHaveTextContent('CODEOWNERS에서 자동 지정'));
    expect(panel).toHaveTextContent('@acme/order-team');
  });

  it('shows the last API editor as the automatic owner when CODEOWNERS found nobody', async () => {
    const source = api('/api/orders', 'POST');
    const target = { ...source, code: { ...source.code!, owner_candidates: [],
      last_change: { author_login: 'bob', commit: 'b'.repeat(40), at: '2024-11-10T00:00:00Z' } },
      owner_assignment: { owners: ['@bob'], source: 'last_editor', version: 1, updated_at: null } } satisfies ApiDetail;
    server.use(http.get(`/api/v1/apis/${target.api_ref}`, () => HttpResponse.json(target)));
    renderApp(`/inventory?api=${target.api_ref}`, { lang: 'ko' });
    const panel = await screen.findByRole('complementary', { name: 'API 상세' });
    await within(panel).findByRole('heading', { name: '기본 정보' });
    expect(valueOf(panel, '담당자')).toHaveTextContent('@bob');
    expect(valueOf(panel, '담당자')).toHaveTextContent('최근 수정자로 자동 지정');
  });

  it('saves a manual owner when CODEOWNERS found nobody', async () => {
    const target = api('/payments/{paymentId}', 'GET');
    renderApp(`/inventory?api=${target.api_ref}`, { lang: 'ko' });
    const panel = await screen.findByRole('complementary', { name: 'API 상세' });
    expect(await within(panel).findByText('지정된 담당자 없음')).toBeInTheDocument();
    expect(panel).not.toHaveTextContent('CODEOWNERS에서 자동 지정');
    fireEvent.click(within(panel).getByRole('button', { name: '담당자 변경' }));
    fireEvent.change(within(panel).getByLabelText('담당자 계정 (쉼표로 구분)'), { target: { value: '@octocat' } });
    fireEvent.click(within(panel).getByRole('button', { name: '저장' }));
    await waitFor(() => expect(panel).toHaveTextContent('수동 변경'));
    expect(panel).toHaveTextContent('@octocat');
    expect(panel).not.toHaveTextContent('The fake API has no PUT');
  });

  it('filters the list by a count tile and keeps the whole-run counts', async () => {
    const requests = recordRequests();
    renderApp('/inventory');
    const list = await screen.findByRole('list', { name: 'Run State Counts' });
    await waitFor(() => expect(list.querySelector('[data-tile="all"]')).toHaveTextContent('All APIs22'));
    const tile = (key: string) => list.querySelector<HTMLButtonElement>(`[data-tile="${key}"] button`)!;
    expect([...list.querySelectorAll('[data-tile]')].map(li => li.getAttribute('data-tile'))).toEqual(['all', 'shadow', 'zombie']);
    expect(tile('all')).toHaveAttribute('aria-pressed', 'true');
    const asked = () => requests().filter(u => u.pathname === '/api/v1/apis').at(-1)!.searchParams;

    fireEvent.click(tile('shadow'));
    await waitFor(() => expect(asked().get('state')).toBe('shadow'));
    expect(tile('shadow')).toHaveAttribute('aria-pressed', 'true');
    expect(tile('all')).toHaveAttribute('aria-pressed', 'false');
    expect(list.querySelector('[data-tile="all"]')).toHaveTextContent('All APIs22');

    fireEvent.click(tile('zombie'));
    await waitFor(() => expect(asked().get('state')).toBe('zombie'));
    expect(tile('shadow')).toHaveAttribute('aria-pressed', 'false');

    fireEvent.click(tile('zombie'));
    await waitFor(() => expect(tile('all')).toHaveAttribute('aria-pressed', 'true'));
    expect(tile('zombie')).toHaveAttribute('aria-pressed', 'false');
  });
});
