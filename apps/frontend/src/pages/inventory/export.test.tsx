// Inventory export (issue #119): an Excel workbook of the list on screen, a check per source, in the screen's words.
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { ApiPriority } from '../../api/types';
import { API_DETAILS } from '../../mocks/data';
import { inventoryXlsx } from '../../mocks/inventoryXlsx';
import { LEGACY_PRIORITY } from '../../mocks/priority';
import { recordRequests, renderApp } from '../../test/render';
import { exportFileName, exportQuery } from './export';
import { readInventoryParams } from './params';

const bodyRows = () => screen.getAllByRole('row').slice(1);
const lastApis = (urls: URL[]) => urls.filter(u => u.pathname === '/api/v1/apis').at(-1)!;

// Saves what the page hands to the browser as a file.
function catchDownloads() {
  const saved: Blob[] = [];
  const names: string[] = [];
  Object.assign(URL, { createObjectURL: vi.fn((b: Blob) => (saved.push(b), 'blob:file')), revokeObjectURL: vi.fn() });
  const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
    names.push(this.download);
  });
  return { saved, names, restore: () => click.mockRestore() };
}

// A sheet of the workbook, row by row. The mock stores ZIP entries without compression, so the XML reads as is.
async function sheetRows(blob: Blob, file = 'xl/worksheets/sheet1.xml'): Promise<string[][]> {
  const text = new TextDecoder().decode(await blob.arrayBuffer());
  // A ZIP entry's name sits right before its data.
  const from = text.indexOf('<worksheet', text.indexOf(file + '<?xml'));
  const sheet = text.slice(from, text.indexOf('</worksheet>', from));
  return [...sheet.matchAll(/<row [^>]*>(.*?)<\/row>/g)].map(r => {
    const out: string[] = [];
    for (const c of r[1]!.matchAll(/<c r="([A-Z]+)\d+"[^>]*?(?:\/>|>(.*?)<\/c>)/g)) {
      const col = [...c[1]!].reduce((n, ch) => n * 26 + ch.charCodeAt(0) - 64, 0) - 1;
      const inner = c[2] ?? '';
      const value = /<t[^>]*>(.*?)<\/t>/.exec(inner)?.[1] ?? /<v>(.*?)<\/v>/.exec(inner)?.[1] ?? '';
      out[col] = value.replaceAll('&lt;', '<').replaceAll('&gt;', '>').replaceAll('&quot;', '"').replaceAll('&amp;', '&');
    }
    return Array.from(out, v => v ?? '');
  });
}

afterEach(() => vi.restoreAllMocks());

describe('Inventory export (#119)', () => {
  it('asks for the list on screen as a workbook: the same filters and sort, the run, the language and time zone, no paging', () => {
    const { query } = readInventoryParams(new URLSearchParams('state=shadow&source=code&q=pay&sort=-calls'));
    const sent = exportQuery('run-1', query, 'ko', 540);
    const { limit: _limit, ...filters } = query;
    expect(sent).toEqual({ ...filters, run_id: 'run-1', lang: 'ko', utc_offset: 540, format: 'xlsx' });
    expect(sent).toMatchObject({ state: ['shadow'], source: ['code'], q: 'pay', sort: '-calls' });
    expect('limit' in sent).toBe(false);
    expect(exportFileName('run-1')).toBe('sade-inventory-run-1.xlsx');
  });

  it('saves as many rows as on screen, in the same order, a check per source, everything the Inventory shows', async () => {
    const requests = recordRequests();
    const files = catchDownloads();
    renderApp('/inventory?state=shadow&sort=-calls');
    const want = API_DETAILS.filter(a => a.state.value === 'shadow');
    await waitFor(() => expect(bodyRows()).toHaveLength(want.length));
    fireEvent.click(screen.getByRole('button', { name: 'Export to Excel' }));
    await waitFor(() => expect(files.saved).toHaveLength(1));
    files.restore();

    const asked = requests().filter(u => u.pathname === '/api/v1/apis/export').at(-1)!.searchParams;
    const list = lastApis(requests()).searchParams;
    expect([asked.get('state'), asked.get('sort'), asked.get('run_id'), asked.get('lang'), asked.get('format')]).toEqual([
      'shadow', '-calls', list.get('run_id'), 'en', 'xlsx',
    ]);
    expect(asked.has('limit') || asked.has('offset')).toBe(false);
    expect(asked.get('utc_offset')).toBe(String(-new Date().getTimezoneOffset()));
    expect(files.names).toEqual([`sade-inventory-${list.get('run_id')}.xlsx`]);

    const rows = await sheetRows(files.saved[0]!);
    expect(rows[0]).toEqual([
      'Method', 'API', 'Service', 'Code', 'Spec', 'Log', 'Base URL', 'Access Scope', 'Access Scope Evidence', 'Spec Status',
      'Spec Differences', 'Calls', 'First Seen', 'Last Seen', 'Status Codes', 'Sensitive Data', 'Gateway', 'External Paths',
      'Server', 'Handler', 'Code Location', 'Priority', 'Priority Status', 'Priority Reasons', 'Priority Rule Version',
    ]);
    const shown = bodyRows().map(r => { const cells = within(r).getAllByRole('cell'); return cells[0]!.textContent! + cells[1]!.textContent!; });
    expect(rows.slice(1).map(l => l[0]! + l[1]!)).toEqual(shown);
    // Shadow APIs are called and not in the spec: Spec 누락 (in the code) or Shadow (in neither).
    for (const l of rows.slice(1)) expect([l[4], l[9] === (l[3] ? 'Undocumented' : 'Shadow')]).toEqual(['', true]);
    await waitFor(() => expect(screen.getByRole('button', { name: 'Export to Excel' })).toBeEnabled());
  }, 15_000);

  it('writes the Korean words when the screen is in Korean', async () => {
    const files = catchDownloads();
    renderApp('/inventory?state=shadow', { lang: 'ko' });
    await waitFor(() => expect(bodyRows().length).toBeGreaterThan(0));
    fireEvent.click(screen.getByRole('button', { name: '엑셀 내려받기' }));
    await waitFor(() => expect(files.saved).toHaveLength(1));
    files.restore();
    const rows = await sheetRows(files.saved[0]!);
    expect(rows[0]!.slice(0, 12)).toEqual(['메서드', 'API', '서비스', '코드', 'Spec', '로그', 'Base URL', '접근 범위', '접근 범위 근거', 'Spec 등록', 'Spec 차이', '호출 수']);
    expect(new Set(rows.slice(1).map(l => l[9]))).toEqual(new Set(API_DETAILS.filter(a => a.state.value === 'shadow').map(a => (a.status === 'shadow' ? 'Shadow' : 'Spec 누락'))));
    expect(rows.slice(1).some(l => l[6]!.includes(' (설정') || l[6]!.includes(' (로그'))).toBe(true);
  }, 15_000);

  it('opens on a Summary, then the same APIs by grade, P1 first and unassessed last', async () => {
    const files = catchDownloads();
    renderApp('/inventory?sort=-calls', { lang: 'ko' });
    await waitFor(() => expect(bodyRows().length).toBeGreaterThan(0));
    fireEvent.click(screen.getByRole('button', { name: '엑셀 내려받기' }));
    await waitFor(() => expect(files.saved).toHaveLength(1));
    files.restore();
    const text = new TextDecoder().decode(await files.saved[0]!.arrayBuffer());
    expect(text.slice(text.indexOf('<sheets>'), text.indexOf('</sheets>')).match(/name="[^"]+"/g)).toEqual(['name="요약"', 'name="우선순위"', 'name="인벤토리"']);
    const rows = await sheetRows(files.saved[0]!, 'xl/worksheets/sheet2.xml');
    const inventory = await sheetRows(files.saved[0]!);
    expect(rows[0]).toEqual(['우선순위', 'API', '서비스', '이 등급인 이유', '최대 가능 등급', '빠진 자료', '수집원', '접근 범위', '민감정보',
      'Spec 등록', '호출 수 (등급 미반영)']);
    expect(rows.length).toBe(inventory.length);
    const rank = (g: string) => (['P1', 'P2', 'P3', 'P4'].indexOf(g) + 5) % 5;
    const ranks = rows.slice(1).map(r => rank(r[0]!));
    expect(ranks).toEqual([...ranks].sort((x, y) => x - y));
    // The mock run has no assessment yet: every row says so.
    for (const r of rows.slice(1)) expect([r[0], r[3], r[4], r[5]]).toEqual(['미평가', '이 결과에는 우선순위 평가가 없음. 다시 분석 필요', '—', '—']);
    const summary = await sheetRows(files.saved[0]!, 'xl/worksheets/sheet3.xml');
    expect(summary[0]).toEqual(['API 관리 우선순위 요약']);
    expect(summary.slice(3, 9).map(r => [r[0], r[2]])).toEqual([['P1', '0'], ['P2', '0'], ['P3', '0'], ['P4', '0'], ['미평가', String(rows.length - 1)], ['합계', String(rows.length - 1)]]);
  }, 15_000);

  it('writes why, the highest possible grade and the missing data, and counts the missing data once in the Summary', async () => {
    const assessed = (grade: 'P1' | 'P3', rule: ApiPriority['matched_rules'][number]): ApiPriority => ({ ...structuredClone(LEGACY_PRIORITY), grade,
      status: 'evaluated', rule_version: 'api-priority-v1', evidence_version: 'priority-evidence-v1', matched_rules: [rule],
      signals: { S: true, E: grade === 'P1', H: null, U: false, M: null, O: grade === 'P1', D: null } });
    const [a, b, c] = API_DETAILS;
    const book = new Blob([inventoryXlsx([{ ...a!, priority: assessed('P3', 'P3_SENSITIVE') }, { ...b!, priority: LEGACY_PRIORITY },
      { ...c!, priority: assessed('P1', 'P1_EXTERNAL_HTTP_SENSITIVE') }], 'ko', 0) as Uint8Array<ArrayBuffer>]);
    const rows = await sheetRows(book, 'xl/worksheets/sheet2.xml');
    expect(rows.slice(1).map(r => [r[0], r[1]])).toEqual([['P1', `${c!.method} ${c!.path_template}`], ['P3', `${a!.method} ${a!.path_template}`],
      ['미평가', `${b!.method} ${b!.path_template}`]]);
    expect(rows[1]!.slice(3, 6)).toEqual(['외부 HTTP, 민감정보', '—', '—']);
    // Only what could lift P3 to P2 is named.
    expect(rows[2]!.slice(3, 6)).toEqual(['민감 분류', 'P2', 'OpenAPI 명세, 인증 선언']);
    expect(rows[1]![10]).toBe(String(c!.usage.calls ?? 0));
    const summary = await sheetRows(book, 'xl/worksheets/sheet3.xml');
    expect(summary[10]).toEqual(['빠진 자료', '채우는 방법', 'API 수']);
    expect(summary.slice(11, 13)).toEqual([['OpenAPI 명세', 'OpenAPI 명세 연결', '1'], ['인증 선언', '코드 또는 명세의 인증 선언', '1']]);
  });
});
