import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { http, HttpResponse } from 'msw';
import { server } from '../../test/setup';
import { hintOf, pressTab, recordRequests, renderApp } from '../../test/render';
// Prepare the lazy legacy page before timing its first table query.
import './FindingsPage';

// Looked up each time, since the table is rendered again when a query starts from nothing.
const current = () => screen.getByRole('table', { name: 'Findings' });
const findingsTable = () => screen.findByRole('table', { name: 'Findings' });
// Finding rows only: group rows and group pager rows have a single cell.
const rows = () => within(current()).getAllByRole('row').slice(1).filter(r => within(r).queryAllByRole('cell').length > 1);
const column = (n: number) => rows().map(r => within(r).getAllByRole('cell')[n]!.textContent);
const groupRows = () => within(current()).getAllByRole('row').filter(r => within(r).queryAllByRole('cell').length === 1 && !within(r).queryByRole('navigation'));
const colWidths = () => [...current().querySelectorAll('col')].map(c => c.style.width);
const findingsCalls = (urls: URL[]) => urls.filter(u => u.pathname === '/api/v1/findings');
const checksCalls = (urls: URL[]) => urls.filter(u => u.pathname === '/api/v1/policies/checks');
const RANK = ['Critical', 'High', 'Medium', 'Low', 'Info'];
const pager = (name = 'Findings pages') => screen.getByRole('navigation', { name });
const page = () => document.querySelector<HTMLElement>('[data-findings-page]')!;
const tableScroll = () => document.querySelector<HTMLElement>('[data-table-scroll]')!;
const panel = () => screen.findByRole('complementary', { name: 'Finding details' });

const sentBodies = () => {
  const sent: { method: string; path: string; body: unknown }[] = [];
  server.events.on('request:start', async ({ request }) => {
    if (request.method === 'GET') return;
    sent.push({ method: request.method, path: new URL(request.url).pathname, body: await request.clone().json() });
  });
  return sent;
};

// A /findings answer with these rows only.
const BASE = {
  policy_name: 'Public API without declared auth', policy_id: 'auth-public-no-auth', category: 'auth', owasp: 'API2:2023', severity: 'high',
  evidence: 'No auth declared', response_codes: [200], first_seen: '2026-11-09T09:00:00Z', last_seen: '2026-11-09T09:00:00Z',
  status: 'open', status_changed_at: null,
};
const target = (path: string) => ({ kind: 'api', ref: 'b3JkZXItc2VydmljZTpHRVQ6L2FwaS9wcm9kdWN0cw', label: `GET ${path}`, method: 'GET', path });
const answerFindings = (items: object[]) => server.use(http.get('/api/v1/findings', () =>
  HttpResponse.json({ items, next_cursor: null, total: items.length, counts: { critical: 0, high: items.length, medium: 0, low: 0, info: 0 } })));

// The page opens grouped; most tests read the flat table.
async function flatFindings(path = '/score') {
  renderApp(path);
  await findingsTable();
  fireEvent.change(screen.getByRole('combobox', { name: 'Add group' }), { target: { value: 'none' } });
  await waitFor(() => expect(groupRows()).toHaveLength(0));
  // The grouped answer stays on screen until the first page arrives.
  await waitFor(() => expect(rows().length).toBeLessThanOrEqual(10), { timeout: 10_000 });
}

// Ticks one value of a multi-value filter (Severity, Module, Status) and closes its menu.
async function toggleFilter(label: string, option: string) {
  fireEvent.keyDown(screen.getByRole('button', { name: new RegExp(`^${label}: `) }), { key: 'Enter' });
  fireEvent.click(await screen.findByRole('menuitemcheckbox', { name: option }));
  fireEvent.keyDown(screen.getByRole('menu'), { key: 'Escape' });
  await waitFor(() => expect(screen.queryByRole('menu')).toBeNull());
}

async function openMembersMe() {
  await flatFindings();
  fireEvent.click(within(current()).getAllByRole('button', { name: 'GET /api/members/me' })[0]!);
  return panel();
}

async function openChecks() {
  const p = await openMembersMe();
  pressTab(within(p).getByRole('tab', { name: 'Security Check Summary' }));
  return within(p).findByRole('region', { name: /Security Check Summary/ });
}

// Each test renders the whole app and waits on several fake requests.
describe('Score', { timeout: 20_000 }, () => {
  it('opens on open findings, most severe first, and sorts by a clicked column', async () => {
    const requests = recordRequests();
    await flatFindings();
    expect(Object.fromEntries(findingsCalls(requests())[0]!.searchParams)).toMatchObject({ status: 'open', sort: 'severity', order: 'desc' });
    const severities = column(0).map(s => RANK.indexOf(s!));
    expect(severities[0]).toBe(0);
    expect(severities).toEqual([...severities].sort((a, b) => a - b));
    expect(new Set(column(4))).toEqual(new Set(['Open']));
    expect(screen.getByRole('columnheader', { name: /Severity/ })).toHaveAttribute('aria-sort', 'descending');
    expect(screen.getByRole('combobox', { name: 'Saved View' })).toHaveValue('open');
    expect(within(pager()).getByText('1-10 of 26')).toBeInTheDocument();
    // Only columns the backend can sort have a sort button.
    expect(screen.getByRole('columnheader', { name: 'Policy' })).not.toHaveAttribute('aria-sort');

    fireEvent.click(within(current()).getByRole('button', { name: /^Module/ }));
    await waitFor(() => expect(screen.getByRole('columnheader', { name: /Module/ })).toHaveAttribute('aria-sort', 'ascending'));
    await waitFor(() => expect(findingsCalls(requests()).at(-1)!.searchParams.get('sort')).toBe('category'));
    await waitFor(() => expect(column(1)[0]).toBe('Authentication & Access'));
    expect(screen.getByRole('columnheader', { name: /Severity/ })).toHaveAttribute('aria-sort', 'none');
  });

  it('pages by offset with page numbers, changes the page size, and starts again after a filter', async () => {
    const requests = recordRequests();
    await flatFindings();
    const first = column(7);
    expect(rows()).toHaveLength(10);
    expect(within(pager()).getByRole('button', { name: 'Page 1' })).toHaveAttribute('aria-current', 'page');
    expect(within(pager()).getByRole('button', { name: 'Page 3' })).toBeInTheDocument();
    expect(within(pager()).getByRole('button', { name: 'Previous page' })).toBeDisabled();

    fireEvent.click(within(pager()).getByRole('button', { name: 'Next page' }));
    await waitFor(() => expect(within(pager()).getByText('11-20 of 26')).toBeInTheDocument());
    await waitFor(() => expect(column(7)).not.toEqual(first));
    const second = findingsCalls(requests()).at(-1)!.searchParams;
    expect(second.get('offset')).toBe('10');
    expect(second.has('cursor')).toBe(false);
    fireEvent.click(within(pager()).getByRole('button', { name: 'Page 3' }));
    await waitFor(() => expect(rows()).toHaveLength(6));
    expect(within(pager()).getByRole('button', { name: 'Next page' })).toBeDisabled();
    fireEvent.click(within(pager()).getByRole('button', { name: 'Previous page' }));
    await waitFor(() => expect(within(pager()).getByText('11-20 of 26')).toBeInTheDocument());
    fireEvent.click(within(pager()).getByRole('button', { name: 'Page 1' }));
    await waitFor(() => expect(column(7)).toEqual(first));

    fireEvent.change(within(pager()).getByRole('combobox'), { target: { value: '20' } });
    await waitFor(() => expect(rows()).toHaveLength(20));
    expect(within(pager()).getByText('1-20 of 26')).toBeInTheDocument();
    fireEvent.click(within(pager()).getByRole('button', { name: 'Next page' }));
    await waitFor(() => expect(within(pager()).getByText('21-26 of 26')).toBeInTheDocument());

    await toggleFilter('Module', 'Authentication & Access');
    await waitFor(() => expect(findingsCalls(requests()).at(-1)!.searchParams.get('category')).toBe('auth'));
    expect(findingsCalls(requests()).at(-1)!.searchParams.get('offset')).toBe('0');
    await waitFor(() => expect(rows()).toHaveLength(7));
    expect(screen.getByText('1-7 of 7')).toBeInTheDocument();
  });

  it('pads short pages so every page, before and after a filter, has as many rows as the page size', async () => {
    // Rows in the body, the blank padding rows included.
    const bodyRows = () => current().querySelectorAll('tbody tr').length;
    await flatFindings();
    expect(bodyRows()).toBe(10);
    fireEvent.click(within(pager()).getByRole('button', { name: 'Page 3' }));
    await waitFor(() => expect(rows()).toHaveLength(6));
    expect(bodyRows()).toBe(10);
    expect(current().querySelectorAll('tbody tr[data-pad]')).toHaveLength(4);
    expect(current().querySelector('tbody tr[data-pad]')).toHaveClass('h-11');

    await toggleFilter('Module', 'Authentication & Access');
    await toggleFilter('Module', 'Sensitive Data Exposure');
    await waitFor(() => expect(within(pager()).getByText('1-10 of 12')).toBeInTheDocument());
    expect(bodyRows()).toBe(10);
    fireEvent.click(within(pager()).getByRole('button', { name: 'Next page' }));
    await waitFor(() => expect(rows()).toHaveLength(2));
    expect(bodyRows()).toBe(10);
  });

  it('closes the detail panel on a page change', async () => {
    await openMembersMe();
    fireEvent.click(within(pager()).getByRole('button', { name: 'Next page' }));
    await waitFor(() => expect(screen.queryByRole('complementary', { name: 'Finding details' })).not.toBeInTheDocument());
  });

  it('reads filters from the URL and writes new ones back to the query', async () => {
    const requests = recordRequests();
    await flatFindings('/score?category=data&severity=high');
    expect(screen.getByRole('button', { name: 'Module: Sensitive Data Exposure' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Severity: High' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Status: All' })).toBeInTheDocument();
    expect(new Set(column(1))).toEqual(new Set(['Sensitive Data Exposure']));
    expect(new Set(column(0))).toEqual(new Set(['High']));
    // A link without status shows every status, resolved included.
    expect(column(4)).toContain('Resolved');
    expect(Object.fromEntries(findingsCalls(requests())[0]!.searchParams)).toMatchObject({ category: 'data', severity: 'high' });

    await toggleFilter('Status', 'Resolved');
    await waitFor(() => expect(column(4)).toEqual(['Resolved']));
    expect(Object.fromEntries(findingsCalls(requests()).at(-1)!.searchParams)).toMatchObject({ category: 'data', severity: 'high', status: 'resolved' });
    expect(screen.getByText('1-1 of 1')).toBeInTheDocument();

    fireEvent.change(screen.getByRole('combobox', { name: 'Saved View' }), { target: { value: 'exposure' } });
    await waitFor(() => expect(screen.getByRole('button', { name: 'Module: Exposed Admin / Debug / Config' })).toBeInTheDocument());
    expect(screen.getByRole('button', { name: 'Severity: All' })).toBeInTheDocument();
    await waitFor(() => expect(new Set(column(1))).toEqual(new Set(['Exposed Admin / Debug / Config'])));
  });

  it('reads a comma separated severity list from an Overview link', async () => {
    const requests = recordRequests();
    await flatFindings('/score?severity=critical,high');
    expect(screen.getByRole('button', { name: 'Severity: Critical, High' })).toBeInTheDocument();
    expect(findingsCalls(requests())[0]!.searchParams.get('severity')).toBe('critical,high');
    expect(within(pager()).getByText('1-10 of 21')).toBeInTheDocument();
    expect(new Set(column(0))).toEqual(new Set(['Critical', 'High']));

    await toggleFilter('Severity', 'Medium');
    await waitFor(() => expect(findingsCalls(requests()).at(-1)!.searchParams.get('severity')).toBe('critical,high,medium'));
    expect(screen.getByRole('button', { name: 'Severity: Critical, High, Medium' })).toBeInTheDocument();
  });

  it('groups the policy filter by category', async () => {
    await flatFindings('/score?policy=inv-shadow-api');
    const select = screen.getByRole('combobox', { name: 'Policy' });
    await waitFor(() => expect(select).toHaveValue('inv-shadow-api'));
    expect([...select.querySelectorAll('optgroup')].map(g => g.label)).toEqual([
      'Authentication & Access', 'Sensitive Data Exposure', 'Inventory Management', 'Exposed Admin / Debug / Config',
      'Security Headers & Cookies', 'Rate Limiting & Availability', 'Data Egress',
    ]);
    expect(new Set(column(7))).toEqual(new Set(['API seen only in logs (shadow)']));
    expect(rows()).toHaveLength(3);
  });

  it('searches after a pause in typing', async () => {
    const requests = recordRequests();
    await flatFindings();
    fireEvent.change(screen.getByRole('searchbox', { name: 'Search Findings' }), { target: { value: 'actuator' } });
    await waitFor(() => expect(findingsCalls(requests()).at(-1)!.searchParams.get('q')).toBe('actuator'));
    await waitFor(() => expect(column(7)).toEqual(['Actuator or debug endpoint answers']));
    expect(findingsCalls(requests()).filter(u => u.searchParams.has('q'))).toHaveLength(1);
  });

  it('groups by Module, Severity and Type, folds each level and drops a level', async () => {
    renderApp('/score');
    await findingsTable();
    const chain = screen.getByRole('group', { name: 'Group by' });
    expect(within(chain).getAllByRole('button').map(b => b.getAttribute('aria-label'))).toEqual(['Remove Module', 'Remove Severity', 'Remove Type']);
    expect(groupRows().map(r => r.textContent)).toEqual([
      'Authentication & Access (7)', 'Sensitive Data Exposure (5)', 'Inventory Management (5)', 'Exposed Admin / Debug / Config (4)',
      'Rate Limiting & Availability (2)', 'Data Egress (3)',
    ]);
    expect(rows()).toHaveLength(0);

    fireEvent.click(screen.getByRole('button', { name: 'Authentication & Access (7)' }));
    expect(screen.getByRole('button', { name: 'Authentication & Access (7)' })).toHaveAttribute('aria-expanded', 'true');
    fireEvent.click(screen.getByRole('button', { name: 'Critical (2)' }));
    fireEvent.click(screen.getByRole('button', { name: 'Public PUT, PATCH or DELETE without auth (2)' }));
    expect(rows()).toHaveLength(2);
    expect(screen.getByText('1-26 of 26')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Critical (2)' }));
    expect(rows()).toHaveLength(0);

    fireEvent.click(within(chain).getByRole('button', { name: 'Remove Type' }));
    fireEvent.click(screen.getByRole('button', { name: 'Authentication & Access (7)' }));
    fireEvent.click(screen.getByRole('button', { name: 'High (4)' }));
    expect(rows()).toHaveLength(4);

    fireEvent.click(within(chain).getByRole('button', { name: 'Remove Module' }));
    fireEvent.click(within(chain).getByRole('button', { name: 'Remove Severity' }));
    await waitFor(() => expect(rows()).toHaveLength(10));
    fireEvent.change(screen.getByRole('combobox', { name: 'Add group' }), { target: { value: 'severity' } });
    await waitFor(() => expect(groupRows().map(r => r.textContent)).toEqual(['Critical (8)', 'High (10)', 'Medium (5)', 'Low (3)']));
  });

  it('pages the rows inside a large group on its own', async () => {
    renderApp('/score?status=all');
    await findingsTable();
    const chain = screen.getByRole('group', { name: 'Group by' });
    fireEvent.click(within(chain).getByRole('button', { name: 'Remove Module' }));
    fireEvent.click(within(chain).getByRole('button', { name: 'Remove Type' }));
    fireEvent.click(await screen.findByRole('button', { name: 'High (12)' }));
    fireEvent.click(screen.getByRole('button', { name: 'Critical (9)' }));
    expect(rows()).toHaveLength(19);
    const high = pager('Pages of High');
    expect(within(high).getByText('1-10 of 12')).toBeInTheDocument();
    expect(screen.queryByRole('navigation', { name: 'Pages of Critical' })).not.toBeInTheDocument();
    fireEvent.click(within(high).getByRole('button', { name: 'Page 2' }));
    expect(rows()).toHaveLength(11);
    expect(within(pager('Pages of High')).getByText('11-12 of 12')).toBeInTheDocument();
  });

  it('uses one set of columns for the flat table and every grouped row', async () => {
    renderApp('/score');
    await findingsTable();
    expect(current()).toHaveClass('table-fixed');
    const grouped = colWidths();
    expect(grouped).toHaveLength(8);
    expect(grouped.filter(Boolean)).toHaveLength(7);
    expect(new Set(groupRows().map(r => within(r).getByRole('cell').getAttribute('colspan')))).toEqual(new Set(['8']));
    fireEvent.click(screen.getByRole('button', { name: 'Data Egress (3)' }));
    fireEvent.click(screen.getByRole('button', { name: 'Critical (2)' }));
    fireEvent.click(screen.getByRole('button', { name: 'Sensitive data sent outside the allow list (2)' }));
    expect(rows().map(r => within(r).getAllByRole('cell').length)).toEqual([8, 8]);
    fireEvent.change(screen.getByRole('combobox', { name: 'Add group' }), { target: { value: 'none' } });
    await waitFor(() => expect(groupRows()).toHaveLength(0));
    expect(colWidths()).toEqual(grouped);
    expect(within(current()).getAllByRole('columnheader')).toHaveLength(8);
  });

  it.each([
    ['no', 0],
    ['one', 1],
    ['many', 26],
  ])('fits the page to the screen with %s findings; only the table and the panel body scroll', async (_, n) => {
    if (n < 26) answerFindings(Array.from({ length: n }, (__, i) => ({ ...BASE, id: `f${i}`, target: target(`/x${i}`) })));
    renderApp('/score');
    await waitFor(() => expect(page()).toBeInTheDocument());
    // The page is exactly as tall as the Shell's scroll box and never scrolls itself.
    // From tablet width up; phones let the page flow with the table capped.
    expect(page()).toHaveClass('md:h-[calc(100dvh-66px)]', 'flex', 'flex-col', 'md:overflow-hidden');
    expect(page().className).not.toMatch(/overflow-(y-)?auto|overflow-scroll/);
    expect(tableScroll()).toHaveClass('min-h-0', 'flex-1', 'overflow-auto');
    if (!n) {
      expect(await within(tableScroll()).findByText('No findings')).toBeInTheDocument();
      return;
    }
    await findingsTable();
    expect(tableScroll()).toContainElement(current());
    expect(current().querySelector('thead')).toHaveClass('sticky', 'top-0');
    // The pager and the row count sit outside the scrolling area.
    expect(tableScroll()).not.toContainElement(screen.getByText(`1-${n} of ${n}`));
  });

  it('keeps the table scroll position when the panel closes and opens again, and starts the panel at the top', async () => {
    await flatFindings();
    const area = tableScroll();
    area.scrollTop = 120;
    fireEvent.click(within(current()).getAllByRole('button', { name: 'GET /api/members/me' })[0]!);
    const first = await panel();
    const body = first.querySelector<HTMLElement>('[data-panel-body]')!;
    expect(body).toHaveClass('min-h-0', 'flex-1', 'overflow-y-auto');
    // The head with the title and close button stays outside the scrolling body.
    expect(body).not.toContainElement(within(first).getByRole('button', { name: 'Close' }));
    expect(body).not.toContainElement(within(first).getByRole('tablist'));
    body.scrollTop = 300;
    fireEvent.click(within(first).getByRole('button', { name: 'Close' }));
    expect(screen.queryByRole('complementary', { name: 'Finding details' })).not.toBeInTheDocument();
    expect(tableScroll()).toBe(area);
    expect(area.scrollTop).toBe(120);
    fireEvent.click(within(current()).getAllByRole('button', { name: 'GET /api/members/me' })[0]!);
    const again = await panel();
    expect(again.querySelector<HTMLElement>('[data-panel-body]')!.scrollTop).toBe(0);
    expect(area.scrollTop).toBe(120);
  });

  it.each([[1280, 720], [1600, 900], [390, 800]])('keeps the table and the panel side by side or stacked at %ix%i', async (w, h) => {
    act(() => {
      Object.assign(window, { innerWidth: w, innerHeight: h });
      window.dispatchEvent(new Event('resize'));
    });
    await openMembersMe();
    const p = await panel();
    // Both live in one flex row (a column on phones), each with min-h-0 so they share the height.
    const row = p.parentElement!;
    expect(row).toHaveClass('flex', 'min-h-0', 'flex-1', 'flex-col', 'md:flex-row');
    expect(row).toContainElement(tableScroll());
    expect(p).toHaveClass('min-h-0', 'flex-col', 'md:w-(--panel-w)');
    expect(p.style.getPropertyValue('--panel-w')).toMatch(/^\d+px$/);
    expect(current()).toHaveClass('min-w-[1320px]');
  });

  it('opens a finding in the panel order of the reference and changes its status', async () => {
    const sent = sentBodies();
    const p = await openMembersMe();
    expect(within(p).getByRole('tab', { name: 'Details' })).toHaveAttribute('aria-selected', 'true');
    const headings = within(p).getAllByRole('heading').map(h => h.textContent);
    expect(headings).toEqual(['Password, token or key field in a response', 'What Happened', "Why That's a Problem", 'What You Should Do', 'Additional Information']);
    expect(within(p).getByText(/^Detection Time:/)).toBeInTheDocument();
    expect(within(p).getByText('password field echoed in response.body')).toBeInTheDocument();
    expect(within(p).getByText('A caller who reads the response can take over the account or the service.')).toBeInTheDocument();
    expect(within(p).getByText('OWASP tag').nextSibling).toHaveTextContent('API3:2023');
    expect(within(p).getByRole('link', { name: 'GET /api/members/me' })).toHaveAttribute('href', expect.stringMatching(/^\/apis\//));
    // The table stays on screen beside the panel.
    expect(current()).toBeInTheDocument();

    const evidence = within(p).getByRole('button', { name: 'Evidence' });
    expect(evidence).toHaveAttribute('aria-expanded', 'false');
    fireEvent.click(evidence);
    expect(evidence).toHaveAttribute('aria-expanded', 'true');
    expect(within(p).getByText('Status Changed')).toBeInTheDocument();

    const status = within(p).getByRole('combobox', { name: 'Status' });
    expect(status).toHaveValue('open');
    fireEvent.change(status, { target: { value: 'acknowledged' } });
    await waitFor(() => expect(sent).toEqual([{ method: 'PATCH', path: '/api/v1/findings/finding-1', body: { status: 'acknowledged' } }]));
    await waitFor(() => expect(within(p).getByRole('combobox', { name: 'Status' })).toHaveValue('acknowledged'));
    // The default view shows open findings only, so the list drops it while the panel stays.
    await waitFor(() => expect(within(pager()).getByText('1-10 of 25')).toBeInTheDocument());
    expect(within(p).getByRole('combobox', { name: 'Status' })).toHaveValue('acknowledged');

    fireEvent.keyDown(window, { key: 'Escape' });
    expect(screen.queryByRole('complementary', { name: 'Finding details' })).not.toBeInTheDocument();
  });

  it('shows a dash for no OWASP, no check tab for a flow, and copies the target', async () => {
    const writeText = vi.fn(() => Promise.resolve());
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
    await flatFindings('/score?category=egress');
    fireEvent.click(within(current()).getAllByRole('button', { name: 'order-service → pg.example.com' })[0]!);
    const p = await panel();
    expect(within(p).getByText('OWASP tag').nextSibling).toHaveTextContent('—');
    expect(column(6)).toEqual(['—', '—', '—']);
    expect(within(p).queryByRole('tab', { name: 'Security Check Summary' })).not.toBeInTheDocument();
    fireEvent.click(within(p).getByRole('button', { name: 'Copy' }));
    expect(writeText).toHaveBeenCalledWith('order-service → pg.example.com');
    expect(await within(p).findByRole('button', { name: 'Copied' })).toBeInTheDocument();
  });

  it('says why a resolved finding closed by itself, and how often a finding came back', async () => {
    await flatFindings('/score?status=resolved');
    const lines = (p: HTMLElement) => within(p).queryAllByText(/^(Closed automatically|Reopened)/).map(e => e.textContent);
    const open = async (name: string) => {
      fireEvent.click(await within(current()).findByRole('button', { name }));
      return panel();
    };
    expect(lines(await open('GET /api/reports/2024'))).toEqual(['Closed automatically: target no longer exists']);
    expect(lines(await open('POST /api/members/signup'))).toEqual(['Closed automatically: no longer detected']);
    // A manual close needs no line.
    expect(lines(await open('GET /api/cart'))).toEqual([]);

    fireEvent.keyDown(window, { key: 'Escape' });
    fireEvent.change(screen.getByRole('combobox', { name: 'Policy' }), { target: { value: 'auth-public-no-auth' } });
    await toggleFilter('Status', 'Resolved');
    await toggleFilter('Status', 'Open');
    expect(lines(await open('GET /api/orders/{orderId}'))).toEqual(['Reopened 2 times']);
  });

  it('uses the policy text on the finding, falls back to /policies when it is missing, and hides empty blocks', async () => {
    answerFindings([
      { ...BASE, id: 'own', target: target('/own'), policy: { summary: 's', impact: 'Own impact text.', remediation: '' } },
      { ...BASE, id: 'older', target: target('/older') },
      { ...BASE, id: 'dropped', target: target('/dropped'), policy: null },
    ]);
    await flatFindings();
    const open = async (name: string) => {
      fireEvent.click(within(current()).getByRole('button', { name }));
      return panel();
    };
    const blocks = (p: HTMLElement) => within(p).getAllByRole('heading', { level: 3 }).map(h => h.textContent);

    let p = await open('GET /own');
    expect(blocks(p)).toEqual(['What Happened', "Why That's a Problem", 'Additional Information']);
    expect(within(p).getByText('Own impact text.')).toBeInTheDocument();

    p = await open('GET /older');
    // The text comes from /policies here, which may still be loading.
    await waitFor(() => expect(blocks(p)).toEqual(['What Happened', "Why That's a Problem", 'What You Should Do', 'Additional Information']));
    expect(within(p).getByText('Anyone on the internet can call it and read or change what it serves.')).toBeInTheDocument();

    p = await open('GET /dropped');
    expect(blocks(p)).toEqual(['What Happened', 'Additional Information']);
  });

  it('loads the security checks only when their tab opens', async () => {
    const requests = recordRequests();
    const p = await openMembersMe();
    await new Promise(r => setTimeout(r, 300));
    expect(checksCalls(requests())).toHaveLength(0);
    pressTab(within(p).getByRole('tab', { name: 'Security Check Summary' }));
    await waitFor(() => expect(checksCalls(requests())).toHaveLength(1));
    expect(await within(p).findByText('78% passed (7 / 9)')).toBeInTheDocument();
  });

  it('summarizes the security checks over the full list, in compact rows, and pages them', async () => {
    const summary = await openChecks();
    expect(within(summary).getByText('for GET /api/members/me')).toBeInTheDocument();
    // 22 policies: 7 pass, 2 fail, 7 not applicable, 6 need data.
    expect(await within(summary).findByText('78% passed (7 / 9)')).toBeInTheDocument();
    expect(within(summary).getByRole('progressbar', { name: 'Checks passed' })).toHaveAttribute('aria-valuenow', '78');
    const list = () => within(summary).getByRole('list', { name: 'Security checks' });
    const statuses = () => within(list()).getAllByRole('listitem').map(li => li.querySelector('[data-check-status]')!.textContent);
    const pages = within(summary).getByRole('navigation', { name: 'Check pages' });
    expect(within(pages).getByText('1-10 of 22')).toBeInTheDocument();
    // One row per check: the name, then the Category, Severity and Status pills on one line.
    const firstRow = within(list()).getAllByRole('listitem')[0]!;
    expect(firstRow).toHaveTextContent('1.Password, token or key field in a response');
    expect(firstRow.lastElementChild).toHaveTextContent('Sensitive Data ExposureCriticalFail');
    const all = [...statuses()];
    expect(all.slice(0, 2)).toEqual(['Fail', 'Fail']);
    expect(await hintOf(within(list()).getAllByText('Pass')[0]!)).toBe('Based on collected data');
    fireEvent.click(within(pages).getByRole('button', { name: 'Page 2' }));
    all.push(...statuses());
    fireEvent.click(within(pages).getByRole('button', { name: 'Page 3' }));
    all.push(...statuses());
    // The last page holds 2 checks and 8 blank rows of the same height.
    expect(list().querySelectorAll('li')).toHaveLength(10);
    expect(list().querySelectorAll('li[data-pad]')).toHaveLength(8);
    expect(all).toHaveLength(22);
    expect(all.filter(s => s === 'Pass')).toHaveLength(7);
    expect(all.filter(s => s === 'Not applicable')).toHaveLength(7);
    expect(all.filter(s => s === 'Not checked')).toHaveLength(6);
    // The stats line does not follow the page.
    expect(within(summary).getByText('78% passed (7 / 9)')).toBeInTheDocument();

    fireEvent.change(within(summary).getByRole('searchbox', { name: 'Search Checks' }), { target: { value: 'hsts' } });
    await waitFor(() => expect(within(list()).getAllByRole('listitem')).toHaveLength(1));
    expect(within(list()).getByText('HSTS missing or weak')).toBeInTheDocument();
    expect(await hintOf(within(list()).getByText('Not checked'))).toBe('Needs data that is not collected yet');
    expect(within(summary).queryByRole('navigation', { name: 'Check pages' })).not.toBeInTheDocument();
    fireEvent.change(within(summary).getByRole('searchbox', { name: 'Search Checks' }), { target: { value: 'exp-' } });
    await waitFor(() => expect(within(list()).getAllByText('Not applicable').length).toBeGreaterThan(0));
    expect(await hintOf(within(list()).getAllByText('Not applicable')[0]!)).toBe('No rule applies to this API');
  });

  it('expands the evidence of a failed check', async () => {
    const summary = await openChecks();
    const toggle = await within(summary).findByRole('button', { name: /Sensitive fields in a public API response/ });
    expect(toggle).toHaveAttribute('aria-expanded', 'false');
    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute('aria-expanded', 'true');
    expect(within(summary).getByText('Response body has email, phone; no auth header in 1,204 calls from public IPs')).toBeInTheDocument();
    // Passing checks have nothing to expand.
    expect(within(summary).queryByRole('button', { name: /Public API without declared auth/ })).not.toBeInTheDocument();
  });

  it('shows an empty state when the API has no check results yet', async () => {
    server.use(http.get('/api/v1/policies/checks', () => HttpResponse.json(
      { type: 'about:blank', title: 'Not found', status: 404, detail: 'No result run' }, { status: 404, headers: { 'Content-Type': 'application/problem+json' } })));
    const summary = await openChecks();
    expect(await within(summary).findByText('No checks for this API yet')).toBeInTheDocument();
    expect(within(summary).queryByRole('alert')).not.toBeInTheDocument();
  });

  it('opens the old /findings address on Score with its filters', async () => {
    const requests = recordRequests();
    renderApp('/findings?category=data&severity=high');
    await findingsTable();
    expect(screen.getByRole('heading', { level: 1, name: 'Score' })).toBeInTheDocument();
    await waitFor(() => expect(findingsCalls(requests()).at(-1)!.searchParams.get('category')).toBe('data'));
    expect(findingsCalls(requests()).at(-1)!.searchParams.get('severity')).toBe('high');
  });
});

// Korean: every word on the screen, the panel and its Security Check Summary. The backend sends policy names,
// texts and evidence in the language asked for (?lang=ko); these answers do the same, so English left on the
// screen can only come from the screen itself.
describe('Score in Korean', { timeout: 20_000 }, () => {
  const table = () => screen.getByRole('table', { name: '탐지 결과' });
  const koGroupRows = () => within(table()).getAllByRole('row').filter(r => within(r).queryAllByRole('cell').length === 1 && !within(r).queryByRole('navigation'));
  const ko = (request: Request) => new URL(request.url).searchParams.get('lang') === 'ko';
  const KO_ROWS = [
    { ...BASE, id: 'f1', target: target('/api/members/me'), policy_name: '인증 없는 외부 노출 API', evidence: '인증 헤더 없이 외부에서 호출됨', response_codes: [200, 500],
      policy: { summary: '요약', impact: '누구나 호출할 수 있습니다.', remediation: '인증을 추가하세요.' } },
    { ...BASE, id: 'f2', target: target('/api/orders'), category: 'data', severity: 'critical', policy_id: 'data-pii', policy_name: '응답에 개인정보 포함',
      evidence: '응답 본문에 이메일 포함', status: 'resolved', resolution: 'target_removed', reopen_count: 2, status_changed_at: '2026-11-10T09:00:00Z', policy: null },
  ];
  const useKoreanAnswers = () => server.use(
    http.get('/api/v1/findings', ({ request }) => HttpResponse.json({
      items: ko(request) ? KO_ROWS : KO_ROWS.map(r => ({ ...r, policy_name: 'English name', evidence: 'English evidence' })),
      next_cursor: null, total: KO_ROWS.length, counts: { critical: 1, high: 1, medium: 0, low: 0, info: 0 },
    })),
    http.get('/api/v1/policies', ({ request }) => HttpResponse.json({ items: [
      { id: 'auth-public-no-auth', name: ko(request) ? '인증 없는 외부 노출 API' : 'Public API without declared auth', severity: 'high', category: 'auth', enabled: true, builtin: true, yaml: '' },
      { id: 'data-pii', name: ko(request) ? '응답에 개인정보 포함' : 'PII in response', severity: 'critical', category: 'data', enabled: true, builtin: true, yaml: '' },
    ] })),
    http.get('/api/v1/policies/checks', ({ request }) => HttpResponse.json({
      api: { ref: 'r', method: 'GET', path: '/api/members/me', label: 'GET /api/members/me' }, passed: 1, total: 2,
      items: [
        { policy_id: 'auth-public-no-auth', name: ko(request) ? '인증 없는 외부 노출 API' : 'English check', category: 'auth', severity: 'high', status: 'fail', evidence: ko(request) ? '인증 헤더 없음' : 'No auth', finding_id: 'f1' },
        { policy_id: 'data-pii', name: ko(request) ? '응답에 개인정보 포함' : 'English check', category: 'data', severity: 'critical', status: 'pass', evidence: null, finding_id: null },
        { policy_id: 'hdr', name: ko(request) ? '보안 헤더 누락' : 'English check', category: 'headers', severity: 'low', status: 'not_applicable', evidence: null, finding_id: null },
        { policy_id: 'rate', name: ko(request) ? '요청 제한 없음' : 'English check', category: 'availability', severity: 'medium', status: 'needs_data', evidence: null, finding_id: null },
      ],
    })),
  );
  // Words that stay as they are: the menu name Score, OWASP and its ids, API, HTTP methods and paths.
  const KEPT = /\bScore\b|\bOWASP\b|\bAPI\d*(?::\d{4})?|\b(?:GET|POST|PUT|PATCH|DELETE|HTTP)\b|\/\S*/g;
  const english = (root: HTMLElement) => {
    const texts: string[] = [];
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    for (let n = walker.nextNode(); n; n = walker.nextNode()) texts.push(n.textContent ?? '');
    root.querySelectorAll('*').forEach(el => ['aria-label', 'placeholder', 'title', 'label'].forEach(a => texts.push(el.getAttribute(a) ?? '')));
    return [...new Set(texts.map(s => s.trim()).filter(s => /[A-Za-z]/.test(s.replace(KEPT, ''))))];
  };

  it('reads Korean everywhere, the panel and its checks included, and asks the backend in Korean', async () => {
    useKoreanAnswers();
    const requests = recordRequests();
    renderApp('/score', { lang: 'ko' });
    await screen.findByRole('table', { name: '탐지 결과' });
    expect([...table().querySelectorAll('th')].map(h => h.textContent!.replace(/[↑↓↕]/g, '')))
      .toEqual(['심각도', '분류', '탐지 시각', '탐지 대상', '상태', '응답 코드', 'OWASP', '정책']);
    expect(within(screen.getByRole('group', { name: '묶음 기준' })).getByText('정책')).toBeInTheDocument();
    // Grouped view: open every group, then the flat table.
    for (let round = 0; round < 3; round++) {
      koGroupRows().flatMap(r => within(r).queryAllByRole('button', { expanded: false })).forEach(b => fireEvent.click(b));
    }
    await screen.findByText('인증 없는 외부 노출 API', { selector: 'td' });
    expect(english(page())).toEqual([]);
    fireEvent.change(screen.getByRole('combobox', { name: '묶음 추가' }), { target: { value: 'none' } });
    await waitFor(() => expect(koGroupRows()).toHaveLength(0));
    expect(english(page())).toEqual([]);
    expect(within(table()).getAllByText('해결됨').length).toBeGreaterThan(0);

    // The resolved one: closed automatically, reopened, evidence shown.
    fireEvent.click(within(table()).getByRole('button', { name: 'GET /api/orders' }));
    let p = await screen.findByRole('complementary', { name: '탐지 결과 상세' });
    fireEvent.click(within(p).getByRole('button', { name: '근거' }));
    expect(within(p).getByText('자동 종료: 대상이 더 이상 없습니다')).toBeInTheDocument();
    expect(english(page())).toEqual([]);

    fireEvent.click(within(table()).getByRole('button', { name: 'GET /api/members/me' }));
    p = await screen.findByRole('complementary', { name: '탐지 결과 상세' });
    for (const h of ['탐지 내용', '문제가 되는 이유', '조치 방법', '추가 정보']) expect(within(p).getByRole('heading', { name: h })).toBeInTheDocument();
    pressTab(within(p).getByRole('tab', { name: '보안 점검 요약' }));
    const summary = await within(p).findByRole('region', { name: /보안 점검 요약/ });
    await within(summary).findByText('보안 헤더 누락');
    fireEvent.click(within(summary).getByRole('button', { name: /인증 없는 외부 노출 API/ }));
    expect(within(summary).getByText('인증 헤더 없음')).toBeInTheDocument();
    expect(english(page())).toEqual([]);

    const langs = (path: string) => requests().filter(u => u.pathname === path).map(u => u.searchParams.get('lang'));
    for (const path of ['/api/v1/findings', '/api/v1/policies', '/api/v1/policies/checks']) {
      expect(langs(path).length).toBeGreaterThan(0);
      expect(langs(path).every(l => l === 'ko')).toBe(true);
    }
  });

  it('changes a status in Korean and keeps the panel in Korean', async () => {
    useKoreanAnswers();
    let patched: URL | null = null;
    server.use(http.patch('/api/v1/findings/:id', ({ request }) => {
      patched = new URL(request.url);
      return HttpResponse.json({ ...KO_ROWS[0], status: 'acknowledged', status_changed_at: '2026-11-12T09:00:00Z' });
    }));
    renderApp('/score?status=all', { lang: 'ko' });
    await screen.findByRole('table', { name: '탐지 결과' });
    fireEvent.change(screen.getByRole('combobox', { name: '묶음 추가' }), { target: { value: 'none' } });
    fireEvent.click((await screen.findAllByRole('button', { name: 'GET /api/members/me' }))[0]!);
    const p = await screen.findByRole('complementary', { name: '탐지 결과 상세' });
    const status = within(p).getByRole('combobox', { name: '상태' });
    expect([...status.querySelectorAll('option')].map(o => o.textContent)).toEqual(['열림', '확인됨', '해결됨']);
    fireEvent.change(status, { target: { value: 'acknowledged' } });
    await waitFor(() => expect(patched?.searchParams.get('lang')).toBe('ko'));
    expect(within(p).getByRole('heading', { level: 2, name: '인증 없는 외부 노출 API' })).toBeInTheDocument();
  });
});
