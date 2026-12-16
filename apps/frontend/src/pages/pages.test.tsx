import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { http, HttpResponse } from 'msw/http';
import { describe, expect, it } from 'vitest';
import type { ApiListItem, Page } from '../api/types';
import { API_DETAILS, toListItem } from '../mocks/data';
import { server } from '../test/setup';
import { pressTab, recordRequests, renderApp } from '../test/render';

const NOT_SHOWN = /\bundefined\b|\bnull\b|NaN/;

describe('Overview', () => {
  it('shows stored asset counts for the pinned run', async () => {
    const { container } = renderApp('/overview');
    expect(await screen.findByRole('list', { name: 'Priority Distribution' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'View Inventory' })).toHaveAttribute('href', expect.stringContaining('run_id=run-20261106-0900'));
    expect(container.textContent).not.toMatch(NOT_SHOWN);
  });
});

const columnNames = () => screen.getAllByRole('columnheader').map(h => h.textContent);
// A page holds 10 rows; the blank rows that fill a short page are aria-hidden and carry data-pad.
const PAGE = 10;
const bodyRows = () => screen.getAllByRole('row').slice(1).filter(r => !r.hasAttribute('data-pad'));
// Radix menus open from the keyboard in jsdom; items are checkboxes.
async function pickFromMenu(trigger: HTMLElement, item: string | RegExp) {
  fireEvent.keyDown(trigger, { key: 'Enter' });
  fireEvent.click(await screen.findByRole('menuitemcheckbox', { name: item }));
  fireEvent.keyDown(screen.getByRole('menu'), { key: 'Escape' });
  await waitFor(() => expect(screen.queryByRole('menu')).toBeNull());
}
const lastApis = (urls: URL[]) => urls.filter(u => u.pathname === '/api/v1/apis').at(-1)!;
// Every page of the fake /apis for a query, in order.
async function allApis(query: string): Promise<ApiListItem[]> {
  const out: ApiListItem[] = [];
  let cursor: string | null = null;
  do {
    const url = new URL(`/api/v1/apis?${query}${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`, window.location.href);
    const page = (await (await fetch(url)).json()) as Page<ApiListItem>;
    out.push(...page.items);
    cursor = page.next_cursor;
  } while (cursor);
  return out;
}

describe('Inventory', () => {
  it('opens with Method and Path first and server priority order, 10 rows per page, without tabs or strikethrough', async () => {
    const requests = recordRequests();
    const { container } = renderApp('/inventory');
    await waitFor(() => expect(bodyRows()).toHaveLength(PAGE));
    expect(columnNames()).toEqual(['Method', 'Path', 'Service', 'Management Priority', 'Sensitive Data', 'Access Scope', 'State', 'Calls', 'Source', 'Base URL']);
    const q = lastApis(requests()).searchParams;
    expect([q.get('sort'), q.get('limit'), q.get('offset')]).toEqual(['priority', '10', '0']);
    const items = await allApis('sort=priority');
    const order = [...items].sort((x, y) => x.api_key.localeCompare(y.api_key));
    expect(items.map(a => a.api_key)).toEqual(order.map(a => a.api_key));
    // The count row starts with every API of the run; the search row carries no count.
    const counts = screen.getByRole('list', { name: 'Run State Counts' });
    await waitFor(() => expect(counts.querySelector('[data-tile="all"]')).toHaveTextContent('All APIs22'));
    expect([...counts.children].map(li => li.getAttribute('data-tile'))).toEqual(['all', 'shadow', 'zombie']);
    expect(screen.queryByText(/^\d+ APIs$/)).toBeNull();
    expect(screen.queryAllByRole('tab')).toEqual([]);
    expect(container.innerHTML).not.toMatch(/line-through/);
    expect(container.textContent).not.toMatch(/Unknown/);
    expect(container.textContent).not.toMatch(NOT_SHOWN);
    // 22 APIs make three pages of 10; the pager is there on every page.
    expect(within(screen.getByRole('navigation', { name: 'Pages' })).getByText('1-10 of 22')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Load More' })).toBeNull();
    // The path breaks only after '/': {paymentId} sits in one unbreakable piece.
    fireEvent.change(screen.getByRole('searchbox'), { target: { value: 'refund' } });
    await waitFor(() => expect(bodyRows()).toHaveLength(1));
    expect(screen.getAllByText(/^{paymentId}/)[0]!.className).toContain('whitespace-nowrap');
  });

  it('shows in the Source column only the sources each API was found in', async () => {
    renderApp('/inventory');
    await waitFor(() => expect(bodyRows()).toHaveLength(PAGE));
    const items = await allApis('sort=priority');
    const NAME = { code: 'Code', spec: 'Spec', log: 'Log' } as const;
    bodyRows().forEach((row, i) => {
      const want = (['code', 'spec', 'log'] as const).filter(s => items[i]!.sources[s]).map(s => NAME[s]);
      const cell = within(row).getAllByRole('cell')[8]!;
      expect([...cell.querySelectorAll('[data-sources] > span')].map(s => s.textContent)).toEqual(want);
    });
  });

  it('pages 10 at a time by default with numbers under the table, a size picker, and goes back to page 1 on a new sort', async () => {
    // 120 APIs from one fake API, answered by offset and limit.
    const base = toListItem(API_DETAILS[0]!);
    server.use(
      http.get('/api/v1/apis', ({ request }) => {
        const q = new URL(request.url).searchParams;
        const offset = Number(q.get('offset') ?? 0), limit = Number(q.get('limit') ?? 10);
        const items = Array.from({ length: Math.max(0, Math.min(limit, 120 - offset)) }, (_, i) => ({
          ...base, api_ref: `${base.api_ref}-${offset + i}`, api_key: `k${offset + i}`, path_template: `/api/item/${offset + i}`,
        }));
        return HttpResponse.json({ items, next_cursor: null, total: 120 }, { headers: { 'SADE-Run-Id': 'run-20261106-0900' } });
      }),
    );
    const requests = recordRequests();
    renderApp('/inventory');
    await screen.findByRole('table');
    const pageRows = () => bodyRows();
    await waitFor(() => expect(pageRows()).toHaveLength(10));
    const pager = within(screen.getByRole('navigation', { name: 'Pages' }));
    expect(pager.getByText('1-10 of 120')).toBeInTheDocument();
    fireEvent.click(pager.getByRole('button', { name: 'Next 5 pages' }));
    await waitFor(() => expect(pageRows()[0]).toHaveTextContent('/api/item/50'));
    fireEvent.click(pager.getByRole('button', { name: 'Next 5 pages' }));
    await waitFor(() => expect(pageRows()[0]).toHaveTextContent('/api/item/100'));
    fireEvent.click(pager.getByRole('button', { name: 'Page 12' }));
    await waitFor(() => expect(pageRows()[0]).toHaveTextContent('/api/item/110'));
    expect(lastApis(requests()).searchParams.get('offset')).toBe('110');
    expect(pager.getByRole('button', { name: 'Next 5 pages' })).toBeDisabled();
    // A new sort starts again from page 1.
    fireEvent.click(within(screen.getByRole('table')).getByRole('button', { name: 'Management Priority' }));
    await waitFor(() => expect(lastApis(requests()).searchParams.get('offset')).toBe('0'));
    expect(lastApis(requests()).searchParams.get('sort')).toBe('-priority');
    await waitFor(() => expect(pageRows()).toHaveLength(10));
    // The viewer can pick 20 rows.
    fireEvent.change(pager.getByRole('combobox', { name: 'Rows per page' }), { target: { value: '20' } });
    await waitFor(() => expect(pageRows()).toHaveLength(20));
    expect(lastApis(requests()).searchParams.get('limit')).toBe('20');
  });

  it('fills a short page with blank rows that screen readers skip, and keeps the pager', async () => {
    renderApp('/inventory');
    await waitFor(() => expect(bodyRows()).toHaveLength(PAGE));
    fireEvent.click(within(screen.getByRole('navigation', { name: 'Pages' })).getByRole('button', { name: 'Page 3' }));
    await waitFor(() => expect(bodyRows()).toHaveLength(2));
    const pads = document.querySelectorAll('tbody tr[data-pad]');
    expect(pads).toHaveLength(PAGE - 2);
    for (const pad of pads) expect(pad).toHaveAttribute('aria-hidden', 'true');
    expect(screen.getByRole('navigation', { name: 'Pages' })).toHaveTextContent('21-22 of 22');
  });

  it('says the rest is loading, not blank rows, while a bigger page size loads', async () => {
    let release!: () => void;
    const held = new Promise<void>(r => { release = r; });
    server.use(http.get('/api/v1/apis', async ({ request }) => {
      if (new URL(request.url).searchParams.get('limit') === '50') await held;
      return undefined;
    }));
    renderApp('/inventory');
    await waitFor(() => expect(bodyRows()).toHaveLength(PAGE));
    fireEvent.change(screen.getByRole('combobox', { name: 'Rows per page' }), { target: { value: '50' } });
    expect(await within(screen.getByRole('table')).findByRole('status')).toHaveTextContent('Loading…');
    expect(document.querySelectorAll('tbody tr[data-pad]')).toHaveLength(0);
    release();
    await waitFor(() => expect(bodyRows()).toHaveLength(22));
    expect(within(screen.getByRole('table')).queryByRole('status')).toBeNull();
  });

  it('reads plain words and values in Korean and keeps the English-only terms (11-11), with no Not in Spec, Required or None', async () => {
    const { container } = renderApp('/inventory', { lang: 'ko' });
    await waitFor(() => expect(bodyRows()).toHaveLength(PAGE));
    const text = container.textContent ?? '';
    for (const word of ['Not in Spec', 'Required', 'None']) expect(text).not.toContain(word);
    // Column titles: plain words in Korean, API and Base URL as they are.
    expect(columnNames()).toEqual(['메서드', '경로', '서비스', '관리 우선순위', '민감정보', '접근 범위', '상태', '호출 수', '출처', 'Base URL']);
    // Source tags: Code and Log in Korean, Spec as it is.
    const tags = new Set([...container.querySelectorAll('[data-sources] > span')].map(s => s.textContent));
    expect([...tags].sort()).toEqual(['Spec', '로그', '코드']);
    // Values and the count row in Korean; Shadow and Zombie stay the industry terms.
    for (const word of ['외부 노출', 'Shadow', 'Zombie', '모든 API', 'Zombie API']) expect(text).toContain(word);
    expect(within(screen.getByRole('navigation', { name: '주 메뉴' })).getByRole('link', { name: /^인벤토리/ })).toHaveAttribute('aria-current', 'page');
    const page = container.querySelector('main')!.textContent ?? '';
    for (const word of ['Service', 'Source', 'Access Scope', 'Calls', 'Public', 'Undocumented', 'Documented', 'Internal', '미승인']) expect(page).not.toContain(word);
    // Filter names on the bar, all of them there from the start.
    const filterBar = within(screen.getByLabelText('필터'));
    expect(filterBar.getAllByRole('button').map(b => b.textContent).slice(0, 7)).toEqual(['관리 우선순위', '메서드', '민감정보 종류', '상태', '접근 범위', '서비스', '출처']);
    expect(screen.queryByRole('button', { name: '필터 더 보기' })).toBeNull();
    // And the values in the filter menus.
    fireEvent.keyDown(filterBar.getByRole('button', { name: '접근 범위' }), { key: 'Enter' });
    const scope = (await screen.findAllByRole('menuitemcheckbox')).map(m => m.textContent);
    expect(scope.slice(0, 3)).toEqual(['외부 노출', '협력사', '내부']);
  });

  it('writes every value, normal ones in quiet grey, and not knowing as the dash (11-11, #148: no blank cells)', async () => {
    const LIST = {
      accessScope: { public: 'Public', partner: 'Partner', internal: 'Internal', unknown: '—' },
      state: { shadow: 'Shadow', zombie: 'Zombie', none: '—' },
    } as const;
    renderApp('/inventory');
    await waitFor(() => expect(bodyRows()).toHaveLength(PAGE));
    const items = await allApis('sort=priority');
    const cells = bodyRows().map(r => within(r).getAllByRole('cell').map(c => c.textContent));
    cells.forEach((row, i) => {
      const a = items[i]!;
      expect(row[5]).toBe(LIST.accessScope[a.access_scope ?? 'unknown']);
      expect(row[6]).toBe(LIST.state[a.state.value ?? 'none']);
      // No blank cell in the value columns; Sensitive Data shows icons (named for screen readers) or the dash.
      for (const c of [...row.slice(1, 4), ...row.slice(5)]) expect(c).not.toBe('');
      const sensitive = within(bodyRows()[i]!).getAllByRole('cell')[4]!;
      if (a.sensitive_labels.length) expect(sensitive.querySelectorAll('[data-category][aria-label]').length).toBeGreaterThan(0);
      else expect(row[4]).toBe('—');
    });
    // A normal value reads as quiet grey text, not a badge.
    fireEvent.change(screen.getByRole('combobox', { name: 'Rows per page' }), { target: { value: '50' } });
    await waitFor(() => expect(bodyRows()).toHaveLength(items.length));
    const internal = within(bodyRows()[items.findIndex(a => a.access_scope === 'internal')]!).getByText('Internal');
    expect(internal.className).toContain('text-muted-foreground');
  });

  it('sorts the final Access Scope from the header with unknown rows last in either direction', async () => {
    const requests = recordRequests();
    renderApp('/inventory');
    await waitFor(() => expect(bodyRows()).toHaveLength(PAGE));
    const header = screen.getByRole('columnheader', { name: 'Access Scope' });
    const button = within(header).getByRole('button', { name: 'Access Scope' });
    const scopes = () => bodyRows().map(row => within(row).getAllByRole('cell')[5]!.textContent);

    fireEvent.click(button);
    expect(header).toHaveAttribute('aria-sort', 'ascending');
    await waitFor(() => expect(lastApis(requests()).searchParams.get('sort')).toBe('access_scope'));
    await waitFor(() => expect(scopes().slice(0, 5)).toEqual(['Public', 'Public', 'Partner', 'Internal', '—']));
    expect(scopes().slice(4)).toEqual(Array(PAGE - 4).fill('—'));

    fireEvent.click(button);
    expect(header).toHaveAttribute('aria-sort', 'descending');
    await waitFor(() => expect(lastApis(requests()).searchParams.get('sort')).toBe('-access_scope'));
    await waitFor(() => expect(scopes().slice(0, 5)).toEqual(['Internal', 'Partner', 'Public', 'Public', '—']));
    expect(scopes().slice(4)).toEqual(Array(PAGE - 4).fill('—'));
  });

  it('filters Public and Sensitive together and preserves a legacy sort URL', async () => {
    const requests = recordRequests();
    renderApp('/inventory?sort=external');
    await waitFor(() => expect(bodyRows()).toHaveLength(PAGE));
    expect(lastApis(requests()).searchParams.get('sort')).toBe('external');
    expect(screen.getByRole('columnheader', { name: 'Access Scope' })).toHaveAttribute('aria-sort', 'none');

    const bar = () => within(screen.getByLabelText('Filters'));
    expect(bar().getByRole('button', { name: 'Access Scope' })).toBeInTheDocument();
    await pickFromMenu(bar().getByRole('button', { name: 'Access Scope' }), 'Public');
    // A type a public API of the run has.
    const label = API_DETAILS.find(a => a.access_scope === 'public' && a.sensitive_labels.length)!.sensitive_labels[0]!;
    await pickFromMenu(bar().getByRole('button', { name: 'Sensitive Type' }), new RegExp(`^${label}\\d*$`));
    await waitFor(() => {
      const q = lastApis(requests()).searchParams;
      expect([q.get('access_scope'), q.get('label'), q.get('sort')]).toEqual(['public', label, 'external']);
      expect(q.has('external')).toBe(false);
    });
    // A picked filter shows its values on its button.
    expect(bar().getByRole('button', { name: 'Access Scope: Public' })).toBeInTheDocument();
    expect(bar().getByRole('button', { name: `Sensitive Type: ${label}` })).toBeInTheDocument();
    // The old rows stay on screen until the filtered ones come.
    await waitFor(() => {
      expect(bodyRows().length).toBeGreaterThan(0);
      for (const row of bodyRows()) expect(row).toHaveTextContent('Public');
    });
    // 22 rows re-render on every click; this one needs more than the default 5 s on a busy machine.
  }, 15_000);

  it('colours methods (text), Public, Sensitive Data icons and the values to watch (badges) in a row', async () => {
    renderApp('/inventory');
    await waitFor(() => expect(bodyRows()).toHaveLength(PAGE));
    // Pick 50 rows a page so all 22 APIs of the run are on screen.
    fireEvent.change(screen.getByRole('combobox', { name: 'Rows per page' }), { target: { value: '50' } });
    await waitFor(() => expect(bodyRows()).toHaveLength(22));
    const methodColours = new Set<string>();
    for (const row of bodyRows()) {
      const coloured = [...row.querySelectorAll<HTMLElement>('[class*="text-danger"], [class*="text-[#"], [class*="text-ok"], [class*="text-amber"], [class*="text-get"], [class*="text-post"], [class*="text-put"], [class*="text-patch"], [class*="text-delete"]')];
      for (const el of coloured) {
        const text = el.textContent ?? '';
        const method = /text-(get|post|put|patch|delete)\b/.exec(el.className);
        if (method) {
          expect(el.className).not.toMatch(/\bbg-/);
          methodColours.add(`${text}:${method[1]}`);
        } else {
          const scopeBadge = ['Public', 'Partner'].includes(text) && /\bbg-/.test(el.className);
          // Sensitive Data: one red filled icon per category.
          const label = el.className.includes('bg-danger-bg') && el.hasAttribute('data-category');
          // Shadow and No Auth Declared are red badges; Zombie, Mismatch and a deprecated API still called yellow filled ones.
          const danger = ['Shadow', 'No Auth Declared'].includes(text) && el.className.includes('bg-danger-bg');
          const caution = ['Zombie', 'Mismatch', 'Deprecated, still called'].includes(text) && el.className.includes('text-amber') && /\bbg-/.test(el.className);
          // Source tags (Code, Spec, Log): one filled colour each.
          const source = ['Code', 'Spec', 'Log'].includes(text) && !!el.closest('[data-sources]') && /\bbg-/.test(el.className);
          expect(scopeBadge || label || danger || caution || source).toBe(true);
        }
      }
    }
    // GET, POST, PATCH and DELETE appear in the fake data, each in its own colour.
    expect([...methodColours].sort()).toEqual(['DELETE:delete', 'GET:get', 'PATCH:patch', 'POST:post']);
  });

  it('offers Neither in State for APIs that are neither Shadow nor Zombie', async () => {
    const requests = recordRequests();
    renderApp('/inventory');
    await waitFor(() => expect(bodyRows()).toHaveLength(PAGE));
    const bar = () => within(screen.getByLabelText('Filters'));
    await pickFromMenu(bar().getByRole('button', { name: 'State' }), /Neither/);
    await waitFor(() => expect(lastApis(requests()).searchParams.get('state')).toBe('none'));
    const neither = API_DETAILS.filter(a => a.state.value === null).length;
    expect(neither).toBeGreaterThan(0);
    await waitFor(() => expect(within(screen.getByRole('navigation', { name: 'Pages' })).getByText(`1-${Math.min(neither, PAGE)} of ${neither}`)).toBeInTheDocument());
    for (const row of bodyRows()) expect(row.querySelector('[data-api-state]')).toHaveAttribute('data-api-state', 'none');
  }, 15_000);

  it('opens old tab addresses as filters', async () => {
    const requests = recordRequests();
    renderApp('/inventory?tab=shadow');
    const shadow = API_DETAILS.filter(a => a.state.value === 'shadow').length;
    await waitFor(() => expect(bodyRows()).toHaveLength(Math.min(shadow, PAGE)));
    expect(lastApis(requests()).searchParams.get('state')).toBe('shadow');
    expect(within(screen.getByLabelText('Filters')).getByRole('button', { name: 'State: Shadow' })).toBeInTheDocument();
  });

  it('shows every main filter from the start, and the others after them only while the address has their values', async () => {
    renderApp('/inventory?kind=api&exposure=public');
    const bar = within(await screen.findByLabelText('Filters'));
    await waitFor(() => expect(bar.getAllByRole('button').map(b => b.textContent).slice(0, 9)).toEqual([
      'Management Priority', 'Method', 'Sensitive Type', 'State', 'Access Scope', 'Service', 'Source',
      'Observed Access Scope: Public', 'Row Kind: APIs',
    ]));
    expect(screen.queryByRole('button', { name: 'More filters' })).toBeNull();
    for (const gone of ['Calls', 'Spec Status']) expect(bar.queryByRole('button', { name: new RegExp(`^${gone}`) })).toBeNull();
  }, 15_000);

  it('lists APIs only, says how many other rows it left out, and shows them on a click (mapping_rules.md 4장)', async () => {
    const requests = recordRequests();
    renderApp('/inventory');
    await waitFor(() => expect(bodyRows()).toHaveLength(PAGE));
    expect(lastApis(requests()).searchParams.get('kind')).toBeNull();
    // The count row counts the listed APIs only.
    expect(document.querySelector('[data-count-of="all"]')?.textContent).toBe(String(API_DETAILS.length));
    const bar = within(screen.getByLabelText('Filters'));
    const note = await bar.findByRole('button', { name: 'Not listed: Probes 1, Outside hosts 1' });
    fireEvent.click(note);
    await waitFor(() => expect(lastApis(requests()).searchParams.get('kind')).toBe('gateway_probe,external_target'));
    await waitFor(() => expect(bodyRows()).toHaveLength(2));
    expect(screen.getByText('Probe at the gateway')).toBeInTheDocument();
    expect(screen.getByText('External target')).toBeInTheDocument();
    expect(screen.getByText('files.example.net')).toBeInTheDocument();
    // The kind filter is on the bar now, and the note is gone while a kind is picked.
    expect(bar.getByRole('button', { name: /^Row Kind: / })).toBeInTheDocument();
    expect(bar.queryByRole('button', { name: /^Not listed/ })).toBeNull();
    fireEvent.click(bar.getByRole('button', { name: 'Clear Filters' }));
    await waitFor(() => expect(bodyRows()).toHaveLength(PAGE));
    expect(await bar.findByRole('button', { name: /^Not listed/ })).toBeInTheDocument();
  }, 15_000);

  it('reads the hidden rows in Korean as 탐색 and 외부', async () => {
    renderApp('/inventory', { lang: 'ko' });
    await waitFor(() => expect(bodyRows()).toHaveLength(PAGE));
    expect(await within(screen.getByLabelText('필터')).findByRole('button', { name: '목록 제외: 탐색 1, 외부 1' })).toBeInTheDocument();
  });

  it('picks row kinds from the Row Kind filter, with their counts', async () => {
    const requests = recordRequests();
    // Row Kind is on the bar only while the address has a kind (from the Not listed note or a link).
    renderApp('/inventory?kind=external_target');
    await waitFor(() => expect(bodyRows()).toHaveLength(1));
    fireEvent.keyDown(within(screen.getByLabelText('Filters')).getByRole('button', { name: /^Row Kind/ }), { key: 'Enter' });
    const options = await screen.findAllByRole('menuitemcheckbox');
    expect(options.map(o => o.textContent)).toEqual([`APIs${API_DETAILS.length}`, 'Probes at the gateway1', 'External targets1', 'Other observations0']);
    fireEvent.click(options[1]!);
    fireEvent.keyDown(document.activeElement ?? document.body, { key: 'Escape' });
    await waitFor(() => expect(lastApis(requests()).searchParams.get('kind')).toBe('external_target,gateway_probe'));
    await waitFor(() => expect(bodyRows()).toHaveLength(2));
  }, 15_000);

  it('lists the sensitive types with None and the states of the run on the main filters, and filters by them', async () => {
    const requests = recordRequests();
    renderApp('/inventory');
    await waitFor(() => expect(bodyRows()).toHaveLength(PAGE));
    const facets = await (await fetch('/api/v1/apis/facets')).json();
    const status = await (await fetch('/api/v1/status')).json();
    const bar = () => within(screen.getByLabelText('Filters'));
    // The main filters are there before anything is picked; Calls is gone.
    for (const name of ['Service', 'Method', 'State', 'Sensitive Type']) expect(bar().getByRole('button', { name })).toBeInTheDocument();
    expect(bar().queryByRole('button', { name: /^Calls/ })).toBeNull();

    // Sensitive Type is one list: Any type, the run's types, then None. None clears the types, and a type clears None.
    const label = facets.labels[0];
    fireEvent.keyDown(bar().getByRole('button', { name: 'Sensitive Type' }), { key: 'Enter' });
    const types = await screen.findAllByRole('menuitemcheckbox');
    expect(types.map(o => o.textContent)).toEqual([`Any type${API_DETAILS.filter(a => a.sensitive_labels.length).length}`,
      ...facets.labels.map((f: { value: string; count: number }) => `${f.value}${f.count}`), 'None']);
    fireEvent.keyDown(screen.getByRole('menu'), { key: 'Escape' });
    await waitFor(() => expect(screen.queryByRole('menu')).toBeNull());
    await pickFromMenu(bar().getByRole('button', { name: 'Sensitive Type' }), new RegExp(`^${label.value}`));
    await waitFor(() => expect(lastApis(requests()).searchParams.get('label')).toBe(label.value));
    await pickFromMenu(bar().getByRole('button', { name: /^Sensitive Type/ }), /^None$/);
    await waitFor(() => {
      const q = lastApis(requests()).searchParams;
      expect([q.get('sensitive'), q.get('label')]).toEqual(['false', null]);
    });
    await pickFromMenu(bar().getByRole('button', { name: /^Sensitive Type/ }), new RegExp(`^${label.value}`));
    await waitFor(() => {
      const q = lastApis(requests()).searchParams;
      expect([q.get('sensitive'), q.get('label')]).toEqual([null, label.value]);
    });

    // State has Shadow, Zombie and Neither, with the run's counts.
    fireEvent.keyDown(bar().getByRole('button', { name: 'State' }), { key: 'Enter' });
    const answers = await screen.findAllByRole('menuitemcheckbox');
    expect(answers.map(a => a.textContent)).toEqual([
      `Shadow${status.counts.by_state.shadow}`,
      `Zombie${status.counts.by_state.zombie}`,
      `— Neither${status.counts.by_state.none}`,
    ]);
    fireEvent.click(answers[1]!);
    fireEvent.keyDown(document.activeElement ?? document.body, { key: 'Escape' });
    await waitFor(() => expect(lastApis(requests()).searchParams.get('state')).toBe('zombie'));
    expect(bar().getByRole('button', { name: 'State: Zombie' })).toBeInTheDocument();

    // Clear selection empties a main filter, which stays on the bar.
    fireEvent.keyDown(bar().getByRole('button', { name: /^State/ }), { key: 'Enter' });
    fireEvent.click(await screen.findByRole('menuitem', { name: 'Clear selection' }));
    await waitFor(() => expect(lastApis(requests()).searchParams.get('state')).toBeNull());
    expect(bar().getByRole('button', { name: 'State' })).toBeInTheDocument();

    fireEvent.click(bar().getByRole('button', { name: 'Clear Filters' }));
    await waitFor(() => expect(bodyRows()).toHaveLength(PAGE));
    expect(bar().getByRole('button', { name: 'Sensitive Type' })).toBeInTheDocument();
  }, 15_000);

  it('searches by path or Base URL after typing stops', async () => {
    renderApp('/inventory');
    await waitFor(() => expect(bodyRows()).toHaveLength(PAGE));
    fireEvent.change(screen.getByRole('searchbox'), { target: { value: 'refund' } });
    await waitFor(() => expect(bodyRows()).toHaveLength(1));
    fireEvent.change(screen.getByRole('searchbox'), { target: { value: 'pay.acme' } });
    await waitFor(() => expect(bodyRows()).toHaveLength(5));
  });

  it('fake /apis sorts in the contract order, ending on api_key', async () => {
    const order = (rows: ApiListItem[], pick: (a: ApiListItem) => number) => rows.map(pick).every((v, i, all) => i === 0 || all[i - 1]! <= v);
    const rank = (list: readonly string[]) => (v: string) => list.indexOf(v);
    expect(order(await allApis('sort=external'), a => rank(['public', 'unknown', 'none'])(a.external))).toBe(true);
    expect(order(await allApis('sort=auth'), a => rank(['none', 'mismatch', 'unknown', 'required'])(a.access.auth_summary))).toBe(true);
    expect(order(await allApis('sort=status'), a => rank(['shadow', 'zombie', 'none'])(a.state.value ?? 'none'))).toBe(true);
    expect(order(await allApis('sort=-calls'), a => -a.usage.calls)).toBe(true);
    const sensitive = await allApis('sort=sensitive');
    const analysed = sensitive.filter(a => a.sensitive_state !== 'not_analyzed');
    expect(sensitive.slice(analysed.length).every(a => a.sensitive_state === 'not_analyzed')).toBe(true);
    expect(order(analysed, a => -a.sensitive_labels.length)).toBe(true);
    const byBase = await allApis('sort=base_url');
    expect(byBase.at(-1)!.base_urls).toEqual([]);
    expect((await allApis('external=public&auth=none,mismatch')).every(a => a.external === 'public' && ['none', 'mismatch'].includes(a.access.auth_summary))).toBe(true);
  });
});

describe('API details', () => {
  it.each(API_DETAILS.map(a => [`${a.method} ${a.path_template}`, a.api_ref]))(
    '%s renders every tab without raw null or undefined',
    async (_, ref) => {
      const { container } = renderApp(`/apis/${ref}`);
      await screen.findByRole('tab', { name: /Fields/ });
      for (const tab of ['Summary', 'Fields', 'Priority Evidence']) {
        pressTab(screen.getByRole('tab', { name: new RegExp(`^${tab}`) }));
        expect(container.textContent).not.toMatch(NOT_SHOWN);
      }
    },
  );

  it('shows the Spec Match section only for an API whose fields differ from its spec', async () => {
    renderApp(`/apis/${API_DETAILS.find(a => a.path_template === '/api/orders')!.api_ref}`);
    expect(await screen.findByText('items[].quantity')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Spec Match' })).toBeInTheDocument();
  });

  it.each(['/payments/health', '/payments/{paymentId}/refund', '/admin/users'])('leaves the Spec Match section out for %s, which has nothing to compare or no difference', async path => {
    renderApp(`/apis/${API_DETAILS.find(a => a.path_template === path)!.api_ref}`);
    await screen.findByLabelText('Key Facts');
    expect(screen.queryByRole('heading', { name: 'Spec Match' })).toBeNull();
  });

  it('keeps two mismatch rows with the same name apart by format and status code', async () => {
    renderApp(`/apis/${API_DETAILS.find(a => a.path_template === '/api/orders')!.api_ref}`);
    await screen.findByText('items[].quantity');
    const totals = screen.getAllByRole('row').filter(r => within(r).queryByText('total'));
    expect(totals).toHaveLength(2);
    expect(totals[0]).toHaveTextContent(/201.*application\/json.*Type Differs/);
    expect(totals[1]).toHaveTextContent(/201.*application\/xml.*Not in Code/);
  });

  it('shows database destinations in the last column of each access row (11-11)', async () => {
    renderApp(`/apis/${API_DETAILS.find(a => a.path_template === '/api/orders')!.api_ref}`);
    const table = within((await screen.findByText('db:postgresql/orders-db:5432/store')).closest('table')!);
    expect(table.getAllByRole('columnheader').map(cell => cell.textContent)).toEqual(['DB operation', 'SQL', 'Table', 'Location', 'DB']);
    expect(table.getAllByText('Database not identified')).toHaveLength(1);
    expect(table.getByText('OrderService.java:41')).toBeInTheDocument();
    expect(table.getByText('CartCache.java')).toBeInTheDocument();
    expect(table.getByText('OrderService.java:41').closest('tr')!.lastElementChild).toHaveTextContent('db:postgresql/orders-db:5432/store');
  });

  it('shows each SQL command with read and write roles for its tables', async () => {
    const api = API_DETAILS.find(a => a.path_template === '/api/orders')!;
    server.use(http.get(`/api/v1/apis/${api.api_ref}`, () => HttpResponse.json({
      ...api, code: { ...api.code!, db_access: [{
        ...api.code!.db_access[0]!, statements: [{
          command: 'UPDATE', tables_complete: true,
          tables: [{ name: 'users', access: 'write' }, { name: 'orders', access: 'read' }],
        }],
      }] },
    })));
    renderApp(`/apis/${api.api_ref}`);
    expect(await screen.findByText('UPDATE')).toBeInTheDocument();
    const cells = within(screen.getByText('UPDATE').closest('tr')!).getAllByRole('cell');
    expect(cells.map(cell => cell.textContent)).toEqual([
      'Read and Write', 'UPDATE', 'users, orders', 'OrderService.java:41', 'db:postgresql/orders-db:5432/store',
    ]);
  });

  it('shows a Redis command in the SQL column and no table, never the key', async () => {
    const api = API_DETAILS.find(a => a.path_template === '/api/orders')!;
    server.use(http.get(`/api/v1/apis/${api.api_ref}`, () => HttpResponse.json({
      ...api, code: { ...api.code!, db_access: [{
        ...api.code!.db_access[0]!, statements: undefined, tables: [], operation: 'read', technology: 'redis',
        execution: { type_name: 'redis.asyncio.Redis', method_name: 'get' },
      }] },
    })));
    renderApp(`/apis/${api.api_ref}`);
    expect(await screen.findByText('GET')).toBeInTheDocument();
    const cells = within(screen.getByText('GET').closest('tr')!).getAllByRole('cell');
    expect(cells.map(cell => cell.textContent).slice(0, 3)).toEqual(['Read', 'GET', 'Not applicable (key-value)']);
  });

  it('shows one plus after the last confirmed table with the incomplete reason on focus', async () => {
    const api = API_DETAILS.find(a => a.path_template === '/api/orders')!;
    server.use(http.get(`/api/v1/apis/${api.api_ref}`, () => HttpResponse.json({
      ...api, code: { ...api.code!, db_access: [{
        ...api.code!.db_access[0]!, statements: [{
          command: 'SELECT', tables_complete: false, tables_incomplete_reason: 'unresolved_mapping',
          tables: [{ name: 'users', access: 'read' }, { name: 'orders', access: 'read' }],
        }],
      }] },
    })));
    renderApp(`/apis/${api.api_ref}`);
    expect(await screen.findByText('SELECT')).toBeInTheDocument();
    expect(screen.queryByText('Table list incomplete')).toBeNull();
    expect(screen.getAllByText('+')).toHaveLength(1);
    expect(screen.getByText('+').parentElement).toHaveTextContent('orders +');
    fireEvent.focus(screen.getByText('+'));
    expect(await screen.findByRole('tooltip')).toHaveTextContent('Some entity mappings could not be resolved, so additional tables cannot be confirmed.');
  });

  it('explains unresolved SQL when a confirmed table has a plus', async () => {
    const api = API_DETAILS.find(a => a.path_template === '/api/orders')!;
    server.use(http.get(`/api/v1/apis/${api.api_ref}`, () => HttpResponse.json({
      ...api, code: { ...api.code!, db_access: [{
        ...api.code!.db_access[0]!, statements: [{
          command: null, tables_complete: false, tables_incomplete_reason: 'unresolved_query',
          tables: [{ name: 'tax_class', access: 'read' }],
        }],
      }] },
    })));
    renderApp(`/apis/${api.api_ref}`);
    expect(await screen.findByText('tax_class')).toBeInTheDocument();
    expect(screen.getByText('tax_class').parentElement).toHaveTextContent('tax_class +');
    fireEvent.focus(screen.getByText('+'));
    expect(await screen.findByRole('tooltip')).toHaveTextContent('The executed SQL could not be resolved, so additional tables cannot be confirmed.');
  });

  it('explains incomplete tables in older scan results without a reason code', async () => {
    const api = API_DETAILS.find(a => a.path_template === '/api/orders')!;
    server.use(http.get(`/api/v1/apis/${api.api_ref}`, () => HttpResponse.json({
      ...api, code: { ...api.code!, db_access: [{
        ...api.code!.db_access[0]!, statements: [{
          command: null, tables_complete: false, tables: [{ name: 'tax_class', access: 'read' }],
        }],
      }] },
    })));
    renderApp(`/apis/${api.api_ref}`);
    expect(await screen.findByText('tax_class')).toBeInTheDocument();
    fireEvent.focus(screen.getByText('+'));
    expect(await screen.findByRole('tooltip')).toHaveTextContent('SQL or entity mappings could not be fully checked, so additional tables cannot be confirmed.');
  });

  it('shows a dash for access rule arguments the scan could not read', async () => {
    const api = API_DETAILS.find(a => a.code?.access?.length)!;
    server.use(
      http.get(`/api/v1/apis/${api.api_ref}`, () =>
        HttpResponse.json({ ...api, code: { ...api.code!, access: [{ ...api.code!.access![0]!, arguments: null }] } }),
      ),
    );
    renderApp(`/apis/${api.api_ref}`);
    expect(await screen.findByText(/^@PreAuthorize/)).toHaveTextContent(/^@PreAuthorize\(—\)/);
  });

  it('shows Base URLs and external paths under More details and the Access Scope in Key Facts', async () => {
    renderApp(`/apis/${API_DETAILS.find(a => a.path_template === '/api/orders')!.api_ref}`);
    const info = (await screen.findByText('More details')).closest('details')!;
    const row = (label: string) => within(info).getByText(label, { selector: 'dt' }).nextElementSibling as HTMLElement;
    expect(row('Base URL')).toHaveTextContent('https://shop.acme.com');
    expect(row('Base URL')).toHaveTextContent('https://api.acme.com');
    expect(row('External Paths')).toHaveTextContent('/shop/api/orders');
    expect(row('External Paths')).toHaveTextContent('/v1/orders');
    // Auth per source (Spec: / Code:) is hidden with Declared Auth for now (11-11).
    expect(screen.queryByText(/^Spec: /)).toBeNull();
    expect(screen.queryByRole('heading', { name: 'Declared Auth' })).toBeNull();
    const scope = screen.getByLabelText('Key Facts').querySelector('[data-fact="Access Scope"]')!;
    expect(scope.querySelector('div')!.lastElementChild).toHaveTextContent('—');
  });

  it('writes State as one value, its reason only on hover (11-11), and the dash when not known', async () => {
    const specStatus = () => screen.getByLabelText('Key Facts').querySelector('[data-fact="State"] > div')!.lastElementChild!.textContent;
    const shadow = API_DETAILS.find(a => a.status === 'shadow')!;
    const first = renderApp(`/apis/${shadow.api_ref}`);
    await screen.findByRole('tab', { name: /Fields/ });
    expect(specStatus()).toBe('Shadow');
    first.unmount();
    const unknown = API_DETAILS.find(a => a.status === 'unknown')!;
    renderApp(`/apis/${unknown.api_ref}`);
    await screen.findByRole('tab', { name: /Fields/ });
    expect(specStatus()).toBe('—');
    expect(screen.queryByText('Not compared: the service has no code or spec, or the API appears only in logs and no request got a 2xx response, so whether the service has it is unknown.')).toBeNull();
    expect(specStatus()).not.toBe('Unknown');
  });

  it('writes every value in API details, the normal ones too', async () => {
    const normal = API_DETAILS.find(a => a.access.auth_summary === 'required' && a.status === 'documented')!;
    const { container } = renderApp(`/apis/${normal.api_ref}`);
    await screen.findByRole('tab', { name: /Fields/ });
    // Each box names its value, the good ones too (12-06).
    expect(screen.getAllByText('Auth required').length).toBeGreaterThan(0);
    expect(container.textContent).not.toContain('Not in Spec');
    const internal = API_DETAILS.find(a => a.access_scope === 'internal')!;
    renderApp(`/apis/${internal.api_ref}`);
    expect((await screen.findAllByText('Internal')).length).toBeGreaterThan(0);
  });

  it('says when the API is not in the run', async () => {
    renderApp('/apis/bm9wZTpHRVQ6L25vcGU');
    expect(await screen.findByText('API Not Found')).toBeInTheDocument();
  });
});

describe('with the backend down', () => {
  it.each(['/overview', '/inventory', `/apis/${API_DETAILS[0]!.api_ref}`])('%s shows an error instead of breaking', async path => {
    server.use(http.all('/api/v1/*', () => HttpResponse.error()));
    renderApp(path);
    expect(await screen.findByRole('alert')).toHaveTextContent(/Could not load/);
    expect(screen.getByText('Cannot Reach the SADE API')).toBeInTheDocument();
    expect(screen.getByRole('navigation', { name: 'Main navigation' })).toBeInTheDocument();
  });

  it('shows the HTTP status when the old backend answers 404', async () => {
    server.use(http.all('/api/v1/*', () => HttpResponse.json({ detail: 'Not Found' }, { status: 404 })));
    renderApp('/overview');
    expect(await screen.findByRole('alert')).toHaveTextContent(/HTTP 404/);
  });
});
