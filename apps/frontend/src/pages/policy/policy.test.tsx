import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { http, HttpResponse } from 'msw';
import { describe, expect, it, vi } from 'vitest';
import { server } from '../../test/setup';
import { choose, recordRequests, renderApp } from '../../test/render';
import { apiGet } from '../../api/client';
import type { SensitiveRules } from '../../api/policy';

const bodies = () => {
  const sent: { method: string; path: string; body: unknown }[] = [];
  server.events.on('request:start', async ({ request }) => {
    if (request.method === 'GET') return;
    const text = await request.clone().text();
    sent.push({ method: request.method, path: new URL(request.url).pathname, body: text ? JSON.parse(text) : undefined });
  });
  return sent;
};

describe('Data Types', () => {
  it('opens built-in field rules, saves replacements and restores defaults without changing user rules', async () => {
    const sent = bodies();
    renderApp('/datatypes');
    fireEvent.change(await screen.findByRole('searchbox'), { target: { value: 'BIRTH_DATE' } });
    fireEvent.click(await screen.findByRole('button', { name: 'Edit rules for BIRTH_DATE' }));
    let dialog = within(await screen.findByRole('dialog', { name: 'Edit built-in rules' }));
    expect(dialog.getByRole('textbox', { name: 'Field names' })).toHaveValue('birth_date, birthdate, birthday, date_of_birth, dob, brth_ymd');
    expect(dialog.getByRole('combobox', { name: 'Data type' })).toBeDisabled();
    fireEvent.change(dialog.getByRole('textbox', { name: 'Field names' }), { target: { value: 'birth_record' } });
    fireEvent.click(dialog.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    const writes = () => sent.filter(s => s.method === 'PUT').map(s => s.body as { builtin_overrides: Record<string, { names: string[] }>; custom_rules: unknown[] });
    expect(writes()[0]!.builtin_overrides['builtin:birth_date:field']!.names).toEqual(['birth_record']);
    expect(writes()[0]!.custom_rules).toHaveLength(1);
    expect(await screen.findByText('Detection rules changed. The Flow tab shows them after a code rescan.')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('switch', { name: 'Detect BIRTH_DATE' }));
    await waitFor(() => expect(screen.getByRole('switch', { name: 'Detect BIRTH_DATE' })).toHaveAttribute('aria-checked', 'false'));
    expect(writes()[1]!.builtin_overrides).toEqual(writes()[0]!.builtin_overrides);
    fireEvent.click(screen.getByRole('button', { name: 'Edit rules for BIRTH_DATE' }));
    dialog = within(await screen.findByRole('dialog'));
    expect(dialog.getByRole('textbox', { name: 'Field names' })).toHaveValue('birth_record');
    fireEvent.click(dialog.getByRole('button', { name: 'Restore defaults' }));
    expect(dialog.getByRole('textbox', { name: 'Field names' })).toHaveValue('birth_date, birthdate, birthday, date_of_birth, dob, brth_ymd');
    fireEvent.click(dialog.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(writes()[2]!.builtin_overrides).toEqual({});
    expect(writes()[2]!.custom_rules).toHaveLength(1);
  }, 20_000);

  it('loads existing value patterns and retains field edits when switching matching methods', async () => {
    const sent = bodies();
    renderApp('/datatypes');
    fireEvent.click(await screen.findByRole('button', { name: 'Edit rules for EMAIL' }));
    const dialog = within(await screen.findByRole('dialog'));
    fireEvent.change(dialog.getByRole('textbox', { name: 'Field names' }), { target: { value: 'mailbox' } });
    fireEvent.change(dialog.getByRole('combobox', { name: 'Match by' }), { target: { value: 'value' } });
    expect(dialog.getByRole('textbox', { name: 'Pattern' })).not.toHaveValue('');
    fireEvent.change(dialog.getByRole('textbox', { name: 'Pattern' }), { target: { value: 'MAIL-\\d{4}' } });
    fireEvent.click(dialog.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(sent.find(s => s.method === 'PUT')!.body).toMatchObject({ builtin_overrides: {
      'builtin:email:field': { names: ['mailbox'], pattern: null, enabled: true },
      'builtin:email:value': { names: [], pattern: 'MAIL-\\d{4}', enabled: true },
    } });
    fireEvent.click(screen.getByRole('button', { name: 'Edit rules for EMAIL' }));
    const reopened = within(await screen.findByRole('dialog'));
    expect(reopened.getByRole('textbox', { name: 'Field names' })).toHaveValue('mailbox');
    fireEvent.change(reopened.getByRole('combobox', { name: 'Match by' }), { target: { value: 'value' } });
    expect(reopened.getByRole('textbox', { name: 'Pattern' })).toHaveValue('MAIL-\\d{4}');
  }, 20_000);

  it('keeps the opening version and the draft when a built-in edit conflicts', async () => {
    const original = await apiGet<SensitiveRules>('/rules/sensitive');
    let changed = false;
    server.use(
      http.get('/api/v1/rules/sensitive', () => {
        if (!changed) return undefined;
        return HttpResponse.json({ ...original, version: 2 });
      }),
      http.put('/api/v1/rules/sensitive', () => {
        changed = true;
        return HttpResponse.json({ type: 'about:blank', title: 'Conflict', status: 409, detail: 'Version conflict' },
          { status: 409, headers: { 'Content-Type': 'application/problem+json' } });
      }),
    );
    const sent = bodies();
    const { client } = renderApp('/datatypes');
    fireEvent.click(await screen.findByRole('button', { name: 'Edit rules for EMAIL' }));
    const dialog = within(await screen.findByRole('dialog'));
    fireEvent.change(dialog.getByRole('textbox', { name: 'Field names' }), { target: { value: 'mailbox' } });
    fireEvent.click(dialog.getByRole('button', { name: 'Save' }));
    expect(await dialog.findByText(/Someone else saved first/)).toBeInTheDocument();
    expect(dialog.getByRole('textbox', { name: 'Field names' })).toHaveValue('mailbox');
    await waitFor(() => expect(client.getQueryData<SensitiveRules>(['policy', '/rules/sensitive', undefined])?.version).toBe(2));
    fireEvent.click(dialog.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(sent.filter(s => s.method === 'PUT')).toHaveLength(2));
    expect(sent.filter(s => s.method === 'PUT').map(s => (s.body as { base_version: number }).base_version)).toEqual([1, 1]);
  });

  it('lists the 19 built-in types with field and value rule marks', async () => {
    renderApp('/datatypes');
    expect(await screen.findByText('PASSPORT')).toBeInTheDocument();
    // 19 types, 10 to a page.
    expect(screen.getAllByRole('switch', { name: /^Detect / })).toHaveLength(10);
    expect(screen.getByText('1-10 of 19')).toBeInTheDocument();
    expect(screen.getByLabelText('Value rules EMAIL')).toHaveTextContent('✓');
    expect(screen.getByLabelText('Value rules NAME')).toHaveTextContent('—');
    expect(screen.getByText('cust_eml, receiver_email')).toBeInTheDocument();
  });

  it('keeps every page the same height and the headers in Korean', async () => {
    renderApp('/datatypes', { lang: 'ko' });
    await screen.findByText('PASSPORT');
    const rowsOnPage = () => screen.getAllByRole('table')[0]!.querySelectorAll('tbody tr').length;
    expect(rowsOnPage()).toBe(10);
    fireEvent.click(within(screen.getAllByRole('navigation').at(-1)!).getByRole('button', { name: /2/ }));
    await screen.findByText('SESSION_COOKIE');
    // 9 types and 1 blank row.
    expect(rowsOnPage()).toBe(10);
    expect(screen.getAllByRole('table')[0]!.querySelectorAll('tbody tr[data-pad]')).toHaveLength(1);
    const heads = [...screen.getAllByRole('table')[0]!.querySelectorAll('thead th')].map(th => th.textContent);
    expect(heads).toEqual(['유형', '분류', '이름 규칙', '값 규칙', '영향도', '사용', '']);
  });

  it('pages the types, changes the page size and goes back to page 1 on a filter', async () => {
    renderApp('/datatypes');
    await screen.findByText('PASSPORT');
    const pages = screen.getByRole('navigation', { name: 'Data type pages' });
    fireEvent.click(within(pages).getByRole('button', { name: 'Page 2' }));
    expect(await screen.findByText('SESSION_COOKIE')).toBeInTheDocument();
    expect(screen.queryByText('PASSPORT')).not.toBeInTheDocument();
    expect(within(pages).getByRole('button', { name: 'Page 2' })).toHaveAttribute('aria-current', 'page');
    fireEvent.change(screen.getByRole('searchbox'), { target: { value: 'a' } });
    expect(within(screen.getByRole('navigation', { name: 'Data type pages' })).getByRole('button', { name: 'Page 1' })).toHaveAttribute('aria-current', 'page');
    fireEvent.change(screen.getByRole('searchbox'), { target: { value: '' } });
    fireEvent.change(within(screen.getByRole('navigation', { name: 'Data type pages' })).getByRole('combobox'), { target: { value: '20' } });
    expect(screen.getAllByRole('switch', { name: /^Detect / })).toHaveLength(19);
    expect(screen.queryByRole('navigation', { name: 'Data type pages' })).not.toBeInTheDocument();
  });

  it('turns a type off with the current version and every user rule', async () => {
    const sent = bodies();
    renderApp('/datatypes');
    fireEvent.click(await screen.findByRole('switch', { name: 'Detect PHONE' }));
    await waitFor(() => expect(screen.getByRole('switch', { name: 'Detect PHONE' })).toHaveAttribute('aria-checked', 'false'));
    const put = sent.find(s => s.method === 'PUT')!.body as { base_version: number; enabled_types: string[]; custom_rules: unknown[] };
    expect(put.base_version).toBe(1);
    expect(put.enabled_types).not.toContain('phone');
    expect(put.enabled_types).toHaveLength(18);
    expect(put.custom_rules).toEqual([{ type_id: 'email', mode: 'field', names: ['cust_eml', 'receiver_email'], pattern: null, enabled: true }]);
  });

  it('saves a changed data impact with the other rules', async () => {
    const sent = bodies();
    renderApp('/datatypes');
    expect(await screen.findByRole('combobox', { name: 'Data impact EMAIL' })).toHaveTextContent('Medium impact');
    expect(screen.getByRole('combobox', { name: 'Data impact PASSPORT' })).toHaveTextContent('High impact');
    await choose('Data impact EMAIL', /^High impact/);
    await waitFor(() => expect(screen.getByRole('combobox', { name: 'Data impact EMAIL' })).toHaveTextContent('High impact'));
    const put = sent.find(s => s.method === 'PUT')!.body as { impacts: Record<string, string>; enabled_types: string[]; custom_rules: unknown[] };
    expect(put.impacts).toEqual({ email: 'high' });
    expect(put.enabled_types).toHaveLength(19);
    expect(put.custom_rules).toHaveLength(1);
  });

  it('saves exact match on a built-in field rule, loads it back and drops the override when it is turned off', async () => {
    const sent = bodies();
    renderApp('/datatypes');
    fireEvent.click(await screen.findByRole('button', { name: 'Edit rules for EMAIL' }));
    let dialog = within(await screen.findByRole('dialog', { name: 'Edit built-in rules' }));
    const box = () => dialog.getByRole('checkbox', { name: /^Exact match only/ });
    expect(box()).not.toBeChecked();
    expect(dialog.getByText('Only names written exactly like these match. Off: variants such as userEmail and emailAddress also match.')).toBeInTheDocument();
    fireEvent.click(box());
    fireEvent.click(dialog.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    const writes = () => sent.filter(s => s.method === 'PUT').map(s => s.body as { builtin_overrides: Record<string, { exact?: boolean }> });
    expect(writes()[0]!.builtin_overrides['builtin:email:field']).toMatchObject({ pattern: null, enabled: true, exact: true });
    expect(writes()[0]!.builtin_overrides['builtin:email:value']).toBeUndefined();
    fireEvent.click(screen.getByRole('button', { name: 'Edit rules for EMAIL' }));
    dialog = within(await screen.findByRole('dialog'));
    expect(box()).toBeChecked();
    // value rules have no exact option
    fireEvent.change(dialog.getByRole('combobox', { name: 'Match by' }), { target: { value: 'value' } });
    expect(dialog.queryByRole('checkbox', { name: /^Exact match only/ })).toBeNull();
    fireEvent.change(dialog.getByRole('combobox', { name: 'Match by' }), { target: { value: 'field' } });
    fireEvent.click(box());
    fireEvent.click(dialog.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(writes()[1]!.builtin_overrides).toEqual({});
  }, 20_000);

  it('adds an exact user field rule and marks it in the rule list', async () => {
    const sent = bodies();
    renderApp('/datatypes');
    await screen.findByText('PASSPORT');
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
    const dialog = within(await screen.findByRole('dialog'));
    fireEvent.change(dialog.getByRole('textbox', { name: 'Field names' }), { target: { value: 'gayoung' } });
    fireEvent.click(dialog.getByRole('checkbox', { name: /^Exact match only/ }));
    fireEvent.click(dialog.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    const put = sent.find(s => s.method === 'PUT')!.body as { custom_rules: Record<string, unknown>[] };
    // the rule saved before keeps its shape: exact is sent only when on
    expect(put.custom_rules[0]).toEqual({ type_id: 'email', mode: 'field', names: ['cust_eml', 'receiver_email'], pattern: null, enabled: true });
    expect(put.custom_rules[1]).toMatchObject({ mode: 'field', names: ['gayoung'], pattern: null, enabled: true, exact: true });
    expect(await screen.findByText('Exact match')).toBeInTheDocument();
  }, 20_000);

  it('tests a sample without saving it, then saves a value rule', { timeout: 20_000 }, async () => {
    const sent = bodies();
    renderApp('/datatypes');
    await screen.findByText('PASSPORT');
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
    const dialog = await screen.findByRole('dialog');
    fireEvent.change(within(dialog).getByRole('combobox', { name: 'Match by' }), { target: { value: 'value' } });
    fireEvent.change(within(dialog).getByRole('textbox', { name: /^Pattern/ }), { target: { value: 'EMP-\\d{6}' } });
    fireEvent.change(within(dialog).getByRole('textbox', { name: /^Sample text/ }), { target: { value: 'EMP-204511' } });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Test' }));
    expect(await within(dialog).findByText('EMP-204511')).toBeInTheDocument();
    expect(sent.filter(s => s.method === 'PUT')).toHaveLength(0);
    expect(sent.find(s => s.path.endsWith('/rules/sensitive/test'))!.body).toEqual({ mode: 'value', pattern: 'EMP-\\d{6}', sample: 'EMP-204511' });

    fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    const put = sent.find(s => s.method === 'PUT')!.body as { custom_rules: { pattern: string | null }[] };
    expect(put.custom_rules.map(r => r.pattern)).toEqual([null, 'EMP-\\d{6}']);
    // The sample is not part of what is saved.
    expect(JSON.stringify(put)).not.toContain('204511');
  });

  it('asks for a code rescan after a detection rule change, not after an impact change, until dismissed', async () => {
    renderApp('/datatypes');
    await screen.findByRole('combobox', { name: 'Data impact EMAIL' });
    await choose('Data impact EMAIL', /^High impact/);
    await waitFor(() => expect(screen.getByRole('combobox', { name: 'Data impact EMAIL' })).toHaveTextContent('High impact'));
    expect(screen.queryByText(/Detection rules changed/)).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('switch', { name: 'Detect PHONE' }));
    expect(await screen.findByText('Detection rules changed. The Flow tab shows them after a code rescan.')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Scan in Source Code' })).toHaveAttribute('href', '/code');
    fireEvent.click(screen.getByRole('button', { name: 'Dismiss rescan notice' }));
    expect(screen.queryByText(/Detection rules changed/)).not.toBeInTheDocument();
  });

  it('keeps the rule list and reloads it when someone saved first', async () => {
    server.use(http.put('/api/v1/rules/sensitive', () => HttpResponse.json({ type: 'about:blank', title: 'Conflict', status: 409, detail: 'Version conflict' }, { status: 409, headers: { 'Content-Type': 'application/problem+json' } })));
    const requests = recordRequests();
    renderApp('/datatypes');
    fireEvent.click(await screen.findByRole('switch', { name: 'Detect CI' }));
    expect(await screen.findByText(/Someone else saved first/)).toBeInTheDocument();
    await waitFor(() => expect(requests().filter(u => u.pathname === '/api/v1/rules/sensitive').length).toBeGreaterThanOrEqual(2));
  });
});

describe('Access Scope', () => {
  it('shows internal and partner ranges and saves them as one row per range', async () => {
    const sent = bodies();
    renderApp('/scoperules');
    const internal = await screen.findByRole('list', { name: 'Internal networks (CIDR) list' });
    expect(within(internal).getAllByRole('listitem').map(li => li.firstChild!.textContent)).toEqual(['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']);
    expect(screen.getByRole('textbox', { name: 'Partner name' })).toHaveValue('PG Partner');
    expect(within(screen.getByRole('list', { name: 'Ranges (CIDR) list' })).getAllByRole('listitem')).toHaveLength(2);

    const add = screen.getByRole('textbox', { name: 'Internal networks (CIDR)' });
    fireEvent.change(add, { target: { value: '10.300.0.0/16' } });
    fireEvent.keyDown(add, { key: 'Enter' });
    expect(screen.getByRole('alert')).toHaveTextContent('10.300.0.0/16');
    expect(within(internal).getAllByRole('listitem')).toHaveLength(3);

    fireEvent.click(screen.getByRole('button', { name: 'Remove 172.16.0.0/12' }));
    fireEvent.click(screen.getByRole('button', { name: 'Remove 192.168.0.0/16' }));
    expect(screen.getByText('Unsaved changes')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(sent.some(s => s.method === 'PATCH')).toBe(true));
    expect(sent.find(s => s.method === 'PATCH')!.body).toEqual({
      base_version: 3,
      internal_networks: ['10.0.0.0/8'],
      partner_ips: [{ name: 'PG Partner', cidr: '203.0.113.0/24' }, { name: 'PG Partner', cidr: '198.51.100.10/32' }],
    });
    expect(await screen.findByText('Saved as settings version 4.')).toBeInTheDocument();
  });

  it('searches and pages a long range list', async () => {
    renderApp('/scoperules');
    const add = await screen.findByRole('textbox', { name: 'Internal networks (CIDR)' });
    fireEvent.change(add, { target: { value: Array.from({ length: 12 }, (_, i) => `10.${i + 1}.0.0/16`).join(', ') } });
    fireEvent.click(screen.getAllByRole('button', { name: 'Add' })[0]!);
    const list = screen.getByRole('list', { name: 'Internal networks (CIDR) list' });
    expect(within(list).getAllByRole('listitem')).toHaveLength(10);
    expect(screen.getByText('1-10 of 15')).toBeInTheDocument();
    fireEvent.change(screen.getByRole('searchbox', { name: 'Search ranges' }), { target: { value: '10.12.' } });
    expect(within(list).getAllByRole('listitem').map(li => li.firstChild!.textContent)).toEqual(['10.12.0.0/16']);
  });

  it('shows the default ranges while nothing is saved, and removing one keeps the others as the list', async () => {
    const sent = bodies();
    const empty = { version: 3, updated_at: null, address_services: [], context_paths: [], gateway_rules: [], service_aliases: [], internal_networks: [], partner_ips: [] };
    server.use(
      http.get('/api/v1/settings', () => HttpResponse.json(empty)),
      http.get('/api/v1/settings/scope/defaults', () => HttpResponse.json({ default_internal_networks: ['10.0.0.0/8', 'fc00::/7'], applied: true })),
    );
    renderApp('/scoperules');
    expect(await screen.findByRole('status', { name: 'Default ranges in use' })).toHaveTextContent('10.0.0.0/8fc00::/7');
    fireEvent.click(screen.getByRole('button', { name: 'Remove fc00::/7' }));
    expect(screen.queryByRole('status', { name: 'Default ranges in use' })).toBeNull();
    const list = screen.getByRole('list', { name: 'Internal networks (CIDR) list' });
    expect(within(list).getAllByRole('listitem').map(li => li.firstChild!.textContent)).toEqual(['10.0.0.0/8']);
    expect(sent.some(s => s.method === 'PATCH')).toBe(false);
  });

  it('tests an address and shows the scope, the range and the address used', async () => {
    renderApp('/scoperules');
    fireEvent.change(await screen.findByRole('textbox', { name: 'Client IP' }), { target: { value: '10.9.9.9' } });
    fireEvent.change(screen.getByRole('textbox', { name: 'X-Forwarded-For (optional)' }), { target: { value: '203.0.113.7' } });
    fireEvent.click(screen.getByRole('button', { name: 'Test' }));
    expect(await screen.findByText('Partner', { selector: '[data-slot=badge]' })).toBeInTheDocument();
    expect(screen.getByText('PG Partner 203.0.113.0/24')).toBeInTheDocument();
    expect(screen.getByText('203.0.113.7', { selector: 'dd' })).toBeInTheDocument();
  });
});

describe('Policies', () => {
  it('groups policies by category and folds a group', async () => {
    renderApp('/policies');
    const auth = await screen.findByRole('button', { name: /Authentication & Access/ });
    expect(screen.getByRole('button', { name: /Data Egress/ })).toBeInTheDocument();
    expect(screen.getByText('auth-public-no-auth')).toBeInTheDocument();
    fireEvent.click(auth);
    expect(auth).toHaveAttribute('aria-expanded', 'false');
    expect(screen.queryByText('auth-public-no-auth')).not.toBeInTheDocument();
  });

  it('gives every category table the same fixed columns', async () => {
    renderApp('/policies');
    await screen.findByText('auth-public-no-auth');
    const tables = screen.getAllByRole('table');
    expect(tables.length).toBe(7);
    const widths = tables.map(t => [...t.querySelectorAll('col')].map(c => c.style.width).join(' '));
    expect(new Set(widths).size).toBe(1);
    expect(widths[0]).toBe(' 120px 130px 200px 40px');
    tables.forEach(t => expect(t).toHaveClass('table-fixed'));
  });

  it('marks needs-data policies and keeps their switch off', async () => {
    renderApp('/policies');
    await screen.findByText('hdr-hsts');
    fireEvent.click(screen.getByRole('button', { name: 'Needs data', pressed: false }));
    expect(screen.queryByText('auth-public-no-auth')).not.toBeInTheDocument();
    const sw = screen.getByRole('switch', { name: 'Use policy HSTS missing or weak' });
    expect(sw).toBeDisabled();
    expect(sw).toHaveAttribute('aria-checked', 'false');
  });

  it('opens a policy row, validates the YAML and shows the line of each error', async () => {
    renderApp('/policies');
    fireEvent.click(await screen.findByText('Public API without declared auth'));
    expect(await screen.findByText('Based on Akto: NoAuth')).toBeInTheDocument();
    const yaml = screen.getByRole('textbox', { name: 'Policy YAML' });
    fireEvent.change(yaml, { target: { value: (yaml as HTMLTextAreaElement).value.replace('severity: high', 'severity: urgent') } });
    fireEvent.click(screen.getByRole('button', { name: 'Validate' }));
    expect(await screen.findByText('Line 4')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
  });

  it('opens the editor right under the clicked row, one at a time, and asks before dropping edits', async () => {
    renderApp('/policies');
    const first = await screen.findByRole('button', { name: /Public API without declared auth/ });
    fireEvent.click(first);
    const panel = await screen.findByRole('textbox', { name: 'Policy YAML' });
    const detailRow = panel.closest('tr')!;
    expect(first).toHaveAttribute('aria-expanded', 'true');
    expect(first).toHaveAttribute('aria-controls', detailRow.id);
    // The detail row sits directly after the policy row.
    expect(first.closest('tr')!.nextElementSibling).toBe(detailRow);
    expect(screen.getByText(/Name, category, OWASP and ID are fixed/)).toBeInTheDocument();

    fireEvent.change(panel, { target: { value: 'id: auth-public-no-auth' } });
    const confirm = vi.spyOn(window, 'confirm').mockReturnValueOnce(false).mockReturnValueOnce(true);
    const second = screen.getByRole('button', { name: /Token, key or session value/ });
    fireEvent.click(second);
    expect(confirm).toHaveBeenCalledTimes(1);
    expect(second).toHaveAttribute('aria-expanded', 'false');
    fireEvent.click(second);
    await waitFor(() => expect(second).toHaveAttribute('aria-expanded', 'true'));
    expect(first).toHaveAttribute('aria-expanded', 'false');
    expect(screen.getAllByRole('textbox', { name: 'Policy YAML' })).toHaveLength(1);

    // Clicking the open row again closes it without asking.
    fireEvent.click(second);
    expect(screen.queryByRole('textbox', { name: 'Policy YAML' })).not.toBeInTheDocument();
    expect(confirm).toHaveBeenCalledTimes(2);
  });

  const ORIGINAL = ['id: inv-shadow-api', 'info:', '  severity: medium', ''].join('\n');
  it('shows Modified and puts a changed built-in policy back to its original', async () => {
    const sent = bodies();
    server.use(http.get('/api/v1/policies', () => HttpResponse.json({ items: [{ id: 'inv-shadow-api', name: 'Shadow API', severity: 'high', category: 'inventory', enabled: true, builtin: true,
      yaml: 'id: inv-shadow-api', modified: true, default_yaml: ORIGINAL }] })));
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    renderApp('/policies');
    expect(await screen.findByText('Modified')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Shadow API/ }));
    fireEvent.click(await screen.findByRole('button', { name: 'Restore original' }));
    await waitFor(() => expect(sent.some(x => x.method === 'PUT')).toBe(true));
    expect(sent.find(x => x.method === 'PUT')!.body).toEqual({ yaml: ORIGINAL });
  });

  it('keeps unsupported Akto policies off and says which fields can change', async () => {
    server.use(http.get('/api/v1/policies', () => HttpResponse.json({ items: [{ id: 'akto-redis-config', name: 'Redis config exposed', severity: 'high', category: 'exposure',
      enabled: false, builtin: true, yaml: 'id: REDIS_CONFIG', format: 'akto', availability: 'unsupported', unsupported_reason: 'operator cookie_expire_filter', akto_ref: 'REDIS_CONFIG' }] })));
    renderApp('/policies');
    expect(await screen.findByRole('switch', { name: 'Use policy Redis config exposed' })).toBeDisabled();
    expect(screen.getAllByText('Unsupported')).toHaveLength(2);
    fireEvent.click(screen.getByRole('button', { name: /Redis config exposed/ }));
    expect(await screen.findByText(/api_selection_filters and validate can change/)).toBeInTheDocument();
  });

  it('asks for policies in the screen language', async () => {
    const requests = recordRequests();
    renderApp('/policies', { lang: 'ko' });
    await screen.findByText('auth-public-no-auth');
    expect(requests().find(u => u.pathname === '/api/v1/policies')!.searchParams.get('lang')).toBe('ko');
  });

  it('runs the policies and turns one off with only the enabled flag', async () => {
    const sent = bodies();
    renderApp('/policies');
    fireEvent.click(await screen.findByRole('switch', { name: 'Use policy API seen only in logs (shadow)' }));
    await waitFor(() => expect(sent.some(s => s.method === 'PUT')).toBe(true));
    expect(sent.find(s => s.method === 'PUT')).toEqual({ method: 'PUT', path: '/api/v1/policies/inv-shadow-api', body: { enabled: false } });
    fireEvent.click(screen.getByRole('button', { name: 'Run now' }));
    expect(await screen.findByText(/^Ran \d+ policies, \d+ findings\./)).toBeInTheDocument();
  });
});

describe('old links', () => {
  it('sends /start to the Overview', async () => {
    renderApp('/start');
    expect(await screen.findByRole('heading', { name: 'Overview', level: 1 })).toBeInTheDocument();
  });
});
