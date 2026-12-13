import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { http, HttpResponse } from 'msw/http';
import { expect, it, vi } from 'vitest';
import { renderApp } from '../../test/render';
import { server } from '../../test/setup';
import { decodeApiRef } from '../../api/client';
import type { FrameworkChecks } from '../../api/types';
import { MOCK_AI_CONFIG, mockChats } from '../../mocks/ai';
import mock from '../../mocks/backend/framework-checks.json';
import { checkMessage, groupCheckMessage, renumber, shortNumber } from './check-copy';

const data = mock as unknown as Omit<FrameworkChecks, 'run'>;
const all = data.areas.flatMap(a => a.items.flatMap(i => i.checks));
const shadow = all.find(c => c.id === '3.2.5-1')!;
const shadowItem = data.areas.flatMap(a => a.items).find(i => i.id === '3.2.5')!;

it('numbers the six areas 1 to 6 and keeps ISMS-P and legal numbers as they are', () => {
  expect(shortNumber('3.2.5')).toBe('2.5');
  expect(shortNumber('3.2.5 ①')).toBe('2.5 ①');
  expect(renumber('근거: API 보안 관리 프레임워크 3.2.5 미등록 API 처리 ①\n- ISMS-P 3.2.1 개인정보 현황관리'))
    .toBe('근거: API 보안 관리 프레임워크 2.5 미등록 API 처리 ①\n- ISMS-P 3.2.1 개인정보 현황관리');
  expect(renumber('API 목록(3.2.3)에 표시하고, 안전성 기준 제6조 제3항')).toBe('API 목록(2.3)에 표시하고, 안전성 기준 제6조 제3항');
});

it('fills the framework copy text from one finding and lists every API in the group text', () => {
  const [first, second] = shadow.findings;
  const one = checkMessage(shadow.copy_template!, first!);
  expect(one).toContain(`[API 보안 조치 요청] ${first!.method} ${first!.path} (${first!.service})`);
  expect(one).toContain(first!.evidence);
  expect(one).toContain('근거: API 보안 관리 프레임워크 2.5');
  expect(one).not.toMatch(/\{(method|path|service|evidence)\}/);
  const group = groupCheckMessage(shadow.copy_template!, shadow, shadow.findings);
  expect(group.split('\n')[0]).toBe(`[API 보안 조치 요청] 2.5 ① 대상 API ${shadow.findings.length}건`);
  expect(group).toContain(`  - ${second!.method} ${second!.path} (${second!.service}): ${second!.evidence}`);
});

it('folds areas and items, and opens the failing ones when filtered', async () => {
  renderApp('/assessments', { lang: 'ko' });
  const card = (await screen.findByText('API 보안 관리 점검')).closest('section')!;
  expect(within(card).getByRole('button', { name: /취약/ })).toHaveTextContent(String(data.summary.fail));
  expect(screen.queryByText('지금 먼저 할 일')).not.toBeInTheDocument();
  const reviewFilter = within(card).getByRole('button', { name: '점검 ' + data.summary.manual });
  fireEvent.click(reviewFilter);
  expect(await screen.findByText(all.find(c => c.status === 'manual')!.question)).toBeVisible();
  expect(screen.queryByText(shadow.question)).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', { name: '전체 점검 항목 접기' }));
  fireEvent.click(screen.getByRole('button', { name: '전체 점검 항목 보기' }));
  expect(screen.getByRole('button', { name: /^2\. 목록 및 명세 관리/ })).toHaveAttribute('aria-expanded', 'true');
  const item = screen.getByRole('button', { name: new RegExp('^2\\.5 ' + shadowItem.name.replace(/[()]/g, '\\$&')) });
  expect(item).toHaveAttribute('aria-expanded', 'false');
  expect(screen.queryByText(shadow.question)).not.toBeInTheDocument();
  fireEvent.click(within(card).getByRole('button', { name: /취약/ }));
  expect(await screen.findByText(shadow.question)).toBeInTheDocument();
  expect(screen.queryByText(all.find(c => c.status === 'manual')!.question)).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', { name: /^2\. 목록 및 명세 관리/ }));
  expect(screen.queryByText(shadow.question)).not.toBeInTheDocument();
});

it('puts the ticked vulnerable APIs in the remediation request it shows and copies', async () => {
  const writeText = vi.fn().mockResolvedValue(undefined);
  Object.assign(navigator, { clipboard: { writeText } });
  renderApp('/assessments', { lang: 'ko' });
  fireEvent.click(await screen.findByRole('button', { name: '전체 점검 항목 보기' }));
  fireEvent.click(screen.getByRole('button', { name: '모두 펼치기' }));
  fireEvent.click(await screen.findByText(shadow.question));
  const failing = shadow.findings.filter(f => f.status === 'fail');
  expect(await screen.findByText(failing[0]!.evidence)).toBeInTheDocument();
  const pre = () => document.querySelector('pre')!;
  expect(pre().textContent).toBe(groupCheckMessage(shadow.copy_template!, shadow, failing));
  expect(screen.getByText(`조치 요청서 (취약 API ${failing.length}건 중 ${failing.length}건 선택)`)).toBeInTheDocument();
  // Untick all but the first: the request becomes the one-API text.
  for (const f of failing.slice(1)) fireEvent.click(screen.getByRole('checkbox', { name: `${f.method} ${f.path}을(를) 조치 요청서에 포함` }));
  expect(pre().textContent).toBe(checkMessage(shadow.copy_template!, failing[0]!));
  fireEvent.click(screen.getByRole('button', { name: '조치 요청서 복사' }));
  await waitFor(() => expect(writeText).toHaveBeenCalledWith(checkMessage(shadow.copy_template!, failing[0]!)));
  fireEvent.click(screen.getByRole('checkbox', { name: `${failing[0]!.method} ${failing[0]!.path}을(를) 조치 요청서에 포함` }));
  expect(screen.getByText('조치 요청서에 포함할 취약 API를 선택하십시오.')).toBeInTheDocument();
  expect(screen.getAllByRole('link', { name: /상세 정보/ })[0]).toHaveAttribute('href', expect.stringContaining('/apis/' + failing[0]!.api_ref));
  expect(screen.getAllByRole('link', { name: '영향 범위' })[0]).toHaveAttribute('href', expect.stringMatching(new RegExp('/flows\\?.*api=' + failing[0]!.api_ref + '.*&impact=1')));
});

it('shows five APIs per page in a check', async () => {
  const many = all.find(c => c.findings.length > 5)!;
  renderApp('/assessments', { lang: 'ko' });
  fireEvent.click(await screen.findByRole('button', { name: '전체 점검 항목 보기' }));
  fireEvent.click(screen.getByRole('button', { name: '모두 펼치기' }));
  fireEvent.click(await screen.findByText(many.question));
  const pages = await screen.findByRole('navigation', { name: 'API 목록 페이지' });
  expect(pages).toHaveTextContent(`${many.findings.length}건 중 1-5`);
  fireEvent.click(within(pages).getByRole('button', { name: '다음' }));
  expect(pages).toHaveTextContent(`${many.findings.length}건 중 6-`);
  expect(within(pages).getByRole('button', { name: '이전' })).toBeEnabled();
});

it('asks the chat about a check only when the user clicks, and reopens the saved conversation from the check', async () => {
  const posts: Record<string, unknown>[] = [];
  server.events.on('request:start', async ({ request }) => {
    if (request.method === 'POST') posts.push(await request.clone().json() as Record<string, unknown>);
  });
  renderApp('/assessments', { lang: 'ko' });
  fireEvent.click(await screen.findByRole('button', { name: '전체 점검 항목 보기' }));
  fireEvent.click(screen.getByRole('button', { name: '모두 펼치기' }));
  fireEvent.click(await screen.findByText(shadow.question));
  expect(posts).toEqual([]);
  fireEvent.click(await screen.findByRole('button', { name: '점검 ' + shortNumber(shadow.id) + ' AI에게 묻기' }));
  const dialog = await screen.findByRole('complementary', { name: 'SADE AI' });
  expect(within(dialog).getByText('점검 ' + shortNumber(shadow.id) + '에 대한 질문')).toBeInTheDocument();
  const question = within(dialog).getByRole('textbox', { name: '이 분석에 관해 질문하기' });
  expect((question as HTMLTextAreaElement).value).toContain(shortNumber(shadow.id));
  expect(posts).toEqual([]);
  await waitFor(() => expect(within(dialog).getByRole('button', { name: '질문 보내기' })).toBeEnabled());
  fireEvent.click(within(dialog).getByRole('button', { name: '질문 보내기' }));
  expect(await within(dialog).findByText('점검 ' + shortNumber(shadow.id) + '은 대상 API 일부가 기준을 채우지 못했습니다.')).toBeVisible();
  expect(posts[0]).toMatchObject({ check_id: shortNumber(shadow.id), provider: 'gemini' });
  fireEvent.click(within(dialog).getByRole('button', { name: '닫기' }));
  fireEvent.click(await screen.findByRole('button', { name: '이전 대화 (1)' }));
  const reopened = await screen.findByRole('complementary', { name: 'SADE AI' });
  expect(await within(reopened).findByText('점검 ' + shortNumber(shadow.id) + '은 대상 API 일부가 기준을 채우지 못했습니다.')).toBeVisible();
}, 20_000);

it('draws the impact of one API in Flows, with a summary of where each step comes from', async () => {
  const ref = 'b3JkZXItc2VydmljZTpQT1NUOi9hcGkvb3JkZXJz';   // order-service POST /api/orders
  renderApp('/flows?api=' + ref + '&impact=1', { lang: 'ko' });
  const panel = await screen.findByRole('complementary', { name: '상세 정보' });
  expect(await within(panel).findByText('payment-service')).toBeInTheDocument();
  expect(within(panel).getByText('orders')).toBeInTheDocument();
  expect(within(panel).getAllByText(/^로그 [\d,]+건$|^코드$|^코드\(후보\)$/).length).toBeGreaterThan(0);
  // Every box says what it is: an API with its service, or a DB table with how it is used.
  const box = (text: string) => screen.getAllByText(text).find(el => el.closest('[data-node]'))!.closest('[data-node]')!;
  await waitFor(() => expect(document.querySelector('[data-node]')).not.toBeNull());
  expect(box('POST /api/orders')).toHaveTextContent('order-service 서비스');
  expect(box('orders')).toHaveTextContent(/DB 테이블/);
  expect(screen.getByText('DB Table')).toBeInTheDocument();
});

it('lists every API in Flows by API and draws the chosen one with APIs as nodes', async () => {
  renderApp('/flows?mode=api', { lang: 'ko' });
  expect(await screen.findByRole('tab', { name: 'API별 흐름', selected: true })).toBeInTheDocument();
  const list = await screen.findByRole('list', { name: 'APIs' });
  const items = await within(list).findAllByRole('button');
  expect(items.length).toBeGreaterThan(5);
  expect(items[0]).toHaveAttribute('aria-current', 'true');
  const orders = items.find(b => b.textContent?.includes('/api/orders') && b.textContent.includes('POST'))!;
  fireEvent.click(orders);
  await waitFor(() => expect(document.querySelector('[data-node="api:order-service:POST:/api/orders"]')).not.toBeNull());
  expect(document.querySelector('[data-node="api:payment-service:POST:/payments"]')).not.toBeNull();
  expect(screen.getByRole('heading', { name: '유입 경로' })).toBeInTheDocument();
});

it('opens chat outside Assessment, continues a saved conversation, sends the API on screen, and links only inventory API references', async () => {
  const path = '/api/orders';
  const ref = 'b3JkZXItc2VydmljZTpQT1NUOi9hcGkvb3JkZXJz';
  const prefix = '📌 AI answer 3: POST ';
  const start = Array.from(prefix).length;
  const posts: Record<string, unknown>[] = [];
  server.use(http.post('/api/v1/ai/chat', async ({ request }) => {
    posts.push(await request.json() as Record<string, unknown>);
    const chat_id = 'chat-' + String(posts.length < 3 ? 1 : 2).padStart(32, '0');
    return HttpResponse.json(posts.length === 3 ? {
      answer: prefix + path + ' or /not-in-inventory', chat_id, provider: 'gemini',
      model: 'gemini-3.5-flash-lite',
      api_links: [{ start, end: start + path.length, api_ref: ref }],
    } : { answer: 'AI answer ' + posts.length, chat_id, provider: 'gemini', model: 'gemini-3.5-flash-lite', api_links: [] });
  }));
  renderApp('/inventory?label=email&access_scope=public,partner&method=GET,POST,bad&tab=shadow&sensitive=false&gateway_bypass=true&arbitrary=ignored&sort=priority', { lang: 'en' });
  fireEvent.click(await screen.findByRole('button', { name: 'Open SADE AI chat' }));
  await waitFor(() => expect(screen.getByRole('textbox', { name: 'Ask about this analysis' })).toBeEnabled());
  const dialog = await screen.findByRole('complementary', { name: 'SADE AI' });
  expect(posts).toEqual([]);
  expect(within(dialog).getByRole('combobox', { name: 'Model' })).toHaveValue('gemini|gemini-3.5-flash-lite');
  expect(within(dialog).getByText('Your question and analysis summary are sent to Gemini.')).toBeInTheDocument();
  const question = within(dialog).getByRole('textbox', { name: 'Ask about this analysis' });
  fireEvent.change(question, { target: { value: 'What are the top priority APIs?' } });
  fireEvent.click(within(dialog).getByRole('button', { name: 'Ask' }));
  expect(await within(dialog).findByText('AI answer 1')).toBeVisible();
  expect(posts[0]).toMatchObject({ question: 'What are the top priority APIs?', language: 'en', provider: 'gemini', model: 'gemini-3.5-flash-lite', page: '/inventory' });
  expect(posts[0]).not.toHaveProperty('chat_id');
  expect(posts[0]?.inventory_filters).toEqual({
    label: 'email', access_scope: 'public,partner', method: 'GET,POST', state: 'shadow',
    sensitive: 'false', gateway_bypass: 'true',
  });
  expect(posts[0]).not.toHaveProperty('inventory_filters_incomplete');

  fireEvent.change(question, { target: { value: 'Why that one?' } });
  fireEvent.click(within(dialog).getByRole('button', { name: 'Ask' }));
  expect(await within(dialog).findByText('AI answer 2')).toBeVisible();
  expect(posts[1]).toMatchObject({ question: 'Why that one?', chat_id: 'chat-' + '1'.padStart(32, '0') });

  fireEvent.change(question, { target: { value: 'Unsent draft' } });
  fireEvent.click(within(dialog).getByRole('button', { name: 'New conversation' }));
  expect(within(dialog).queryByText('AI answer 2')).not.toBeInTheDocument();
  expect(question).toHaveValue('');

  fireEvent.change(question, { target: { value: 'Fresh question' } });
  fireEvent.click(within(dialog).getByRole('button', { name: 'Ask' }));
  const api = await within(dialog).findByRole('link', { name: path });
  expect(api).toHaveAttribute('href', '/apis/' + ref + '?run_id=' + encodeURIComponent(String(posts[0]?.run_id)));
  expect(within(dialog).queryByRole('link', { name: '/not-in-inventory' })).not.toBeInTheDocument();
  expect(posts[2]).toMatchObject({ question: 'Fresh question' });
  expect(posts[2]).not.toHaveProperty('chat_id');

  // The chat is not a modal: following an API link moves the page and the chat stays open beside it.
  fireEvent.click(api);
  expect(await screen.findByRole('link', { name: 'Back to Inventory' })).toBeVisible();
  const reopened = screen.getByRole('complementary', { name: 'SADE AI' });
  expect(within(reopened).getByRole('link', { name: path })).toBeVisible();
  // On the API's page the chat sends that API with the question, until the user leaves it out.
  expect(await within(reopened).findByText('Current API')).toBeVisible();
  fireEvent.change(question, { target: { value: 'Is this API risky?' } });
  fireEvent.click(within(reopened).getByRole('button', { name: 'Ask' }));
  await waitFor(() => expect(posts).toHaveLength(4));
  expect(posts[3]).toMatchObject({ question: 'Is this API risky?', api_refs: [ref], page: '/apis' });
  expect(posts[3]).not.toHaveProperty('inventory_filters');
  fireEvent.click(within(reopened).getByRole('button', { name: 'Ask without POST /api/orders' }));
  expect(within(reopened).queryByText('Current API')).not.toBeInTheDocument();
  fireEvent.change(question, { target: { value: 'And in general?' } });
  fireEvent.click(within(reopened).getByRole('button', { name: 'Ask' }));
  await waitFor(() => expect(posts).toHaveLength(5));
  expect(posts[4]).toMatchObject({ api_refs: [] });
  // The page behind stays usable while the chat is open.
  fireEvent.click(screen.getByRole('link', { name: 'Back to Inventory' }));
  expect(await screen.findByRole('complementary', { name: 'SADE AI' })).toBeVisible();
  await waitFor(() => expect(screen.queryByText('Current API')).not.toBeInTheDocument());

  fireEvent.click(within(reopened).getByRole('link', { name: 'Model settings' }));
  const model = await screen.findByLabelText('Model ID');
  await waitFor(() => expect(model).toHaveFocus());
});

async function openScreenChat(url: string) {
  const posts: Record<string, unknown>[] = [];
  server.use(http.post('/api/v1/ai/chat', async ({ request }) => {
    posts.push(await request.json() as Record<string, unknown>);
    return HttpResponse.json({ answer: 'OK', chat_id: 'chat-' + '1'.padStart(32, '0'), provider: 'gemini', model: 'gemini-3.5-flash-lite', api_links: [] });
  }));
  renderApp(url, { lang: 'en' });
  fireEvent.click(await screen.findByRole('button', { name: 'Open SADE AI chat' }));
  await waitFor(() => expect(screen.getByRole('textbox', { name: 'Ask about this analysis' })).toBeEnabled());
  const dialog = await screen.findByRole('complementary', { name: 'SADE AI' });
  const ask = async (question: string) => {
    const index = posts.length;
    fireEvent.change(within(dialog).getByRole('textbox', { name: 'Ask about this analysis' }), { target: { value: question } });
    await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Ask' })).toBeEnabled());
    fireEvent.click(within(dialog).getByRole('button', { name: 'Ask' }));
    await waitFor(() => expect(posts).toHaveLength(index + 1));
    return posts[index]!;
  };
  return { dialog, ask };
}

it.each([
  ['/inventory?ignored=skip&method=invalid', undefined, undefined],
  ['/inventory?label=email&q=' + 'a'.repeat(513), undefined, true],
  ['/flows?data=email&service=ignored', { label: 'email' }, undefined],
  ['/flows?data=' + 'a'.repeat(513), undefined, true],
] as const)('sends only the active filters from Inventory or Flows and flags oversized selections (%#)', async (url, filters, incomplete) => {
  const { ask } = await openScreenChat(url);
  const body = await ask('How many APIs?');
  expect(body.inventory_filters).toEqual(filters);
  expect(body.inventory_filters_incomplete).toBe(incomplete);
});

it('sends the API automatically shown in Flows and drops it on returning to the service map', async () => {
  const { dialog, ask } = await openScreenChat('/flows?mode=api');
  const list = await screen.findByRole('list', { name: 'APIs' });
  await within(dialog).findByText('Current API');
  const selected = within(list).getByRole('button', { current: true });
  const body = await ask('What is this API?');
  expect(body.api_refs).toHaveLength(1);
  const key = decodeApiRef((body.api_refs as string[])[0]!)!;
  for (const piece of key.split(':')) expect(selected).toHaveTextContent(piece);
  const other = within(list).getAllByRole('button').find(item => item !== selected)!;
  fireEvent.click(other);
  await waitFor(() => expect(other).toHaveAttribute('aria-current', 'true'));
  const changed = await ask('What about this one?');
  expect(changed.api_refs).not.toEqual(body.api_refs);
  const nextKey = decodeApiRef((changed.api_refs as string[])[0]!)!;
  for (const piece of nextKey.split(':')) expect(other).toHaveTextContent(piece);
  fireEvent.click(screen.getByRole('tab', { name: 'Service map' }));
  await waitFor(() => expect(within(dialog).queryByText('Current API')).not.toBeInTheDocument());
  expect((await ask('What is on this map?')).api_refs).toEqual([]);
});

it('tracks Inventory panel changes and only omits the current selection when requested', async () => {
  const { dialog, ask } = await openScreenChat('/inventory');
  const links = await waitFor(() => {
    const items = document.querySelectorAll<HTMLAnchorElement>('tbody a[href^="/apis/"]');
    expect(items.length).toBeGreaterThan(1);
    return Array.from(items);
  });
  const ref = (index: number) => links[index]!.pathname.split('/').at(-1);
  fireEvent.click(links[0]!);
  await within(dialog).findByText('Current API');
  expect((await ask('Which API?')).api_refs).toEqual([ref(0)]);
  fireEvent.click(within(dialog).getByRole('button', { name: /^Ask without / }));
  expect((await ask('In general?')).api_refs).toEqual([]);
  fireEvent.click(links[1]!);
  await within(dialog).findByText('Current API');
  expect((await ask('What changed?')).api_refs).toEqual([ref(1)]);
  fireEvent.click(links[0]!);
  await within(dialog).findByText('Current API');
  expect((await ask('Back to this one?')).api_refs).toEqual([ref(0)]);
  fireEvent.keyDown(window, { key: 'Escape' });
  await waitFor(() => expect(within(dialog).queryByText('Current API')).toBeNull());
  expect((await ask('And now?')).api_refs).toEqual([]);
}, 30_000);

it('keeps saved conversations in a list that can be reopened and deleted', async () => {
  renderApp('/inventory', { lang: 'en' });
  fireEvent.click(await screen.findByRole('button', { name: 'Open SADE AI chat' }));
  // The panel remounts once the current run is known, so look the box up after that.
  await waitFor(() => expect(screen.getByRole('textbox', { name: 'Ask about this analysis' })).toBeEnabled(), { timeout: 5000 });
  const dialog = screen.getByRole('complementary', { name: 'SADE AI' });
  const question = within(dialog).getByRole('textbox', { name: 'Ask about this analysis' });
  fireEvent.change(question, { target: { value: 'Which APIs are public?' } });
  fireEvent.click(within(dialog).getByRole('button', { name: 'Ask' }));
  expect(await within(dialog).findByText('분석 결과를 기준으로 답변합니다.')).toBeVisible();
  fireEvent.click(within(dialog).getByRole('button', { name: 'New conversation' }));
  fireEvent.click(within(dialog).getByRole('button', { name: 'Previous conversations' }));
  fireEvent.click(await within(dialog).findByRole('button', { name: /^Which APIs are public\?/ }));
  expect(await within(dialog).findByText('분석 결과를 기준으로 답변합니다.')).toBeVisible();
  fireEvent.click(within(dialog).getByRole('button', { name: 'Previous conversations' }));
  fireEvent.click(await within(dialog).findByRole('button', { name: 'Delete conversation Which APIs are public?' }));
  expect(await within(dialog).findByText('No saved conversations for this analysis yet.')).toBeVisible();
}, 20_000);

const setScreen = (width: number) => {
  Object.defineProperty(window, 'innerWidth', { configurable: true, value: width });
  window.dispatchEvent(new Event('resize'));
};
const push = () => document.documentElement.style.getPropertyValue('--sade-chat-push');

it('docks the chat at the right, folds it to a rail and back with the conversation kept, and resizes it', async () => {
  const before = window.innerWidth;
  setScreen(1600);
  renderApp('/inventory', { lang: 'en' });
  fireEvent.click(await screen.findByRole('button', { name: 'Open SADE AI chat' }));
  await waitFor(() => expect(screen.getByRole('textbox', { name: 'Ask about this analysis' })).toBeEnabled(), { timeout: 5000 });
  const question = screen.getByRole('textbox', { name: 'Ask about this analysis' });
  fireEvent.change(question, { target: { value: 'Which APIs are public?' } });
  fireEvent.click(screen.getByRole('button', { name: 'Ask' }));
  expect(await screen.findByText('분석 결과를 기준으로 답변합니다.')).toBeVisible();

  const handle = screen.getByRole('separator', { name: 'Resize SADE AI' });
  expect(handle).toHaveAttribute('aria-valuenow', '400');
  fireEvent.keyDown(handle, { key: 'ArrowLeft' });
  expect(handle).toHaveAttribute('aria-valuenow', '416');

  fireEvent.click(screen.getByRole('button', { name: 'Collapse SADE AI' }));
  expect(screen.queryByRole('textbox', { name: 'Ask about this analysis' })).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', { name: 'Expand SADE AI' }));
  expect(await screen.findByText('분석 결과를 기준으로 답변합니다.')).toBeVisible();
  expect(screen.getByRole('separator', { name: 'Resize SADE AI' })).toHaveAttribute('aria-valuenow', '416');

  fireEvent.click(screen.getByRole('button', { name: 'Close' }));
  expect(screen.queryByRole('complementary', { name: 'SADE AI' })).not.toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Open SADE AI chat' })).toBeVisible();
  setScreen(before);
}, 20_000);

it('keeps the page beside the chat on a laptop screen by narrowing the chat, and lies over the page only when there is no room', async () => {
  const before = window.innerWidth;
  try {
    setScreen(1100);
    renderApp('/inventory', { lang: 'en' });
    fireEvent.click(await screen.findByRole('button', { name: 'Open SADE AI chat' }));
    const handle = await screen.findByRole('separator', { name: 'Resize SADE AI' });
    // 1100 wide, no sidebar width in the test page: 1100 - 24 - 640 leaves 436, so the chosen 400 fits.
    expect(handle).toHaveAttribute('aria-valuenow', '400');
    expect(push()).toBe('408px');
    setScreen(1000);
    // 1000 - 24 - 640 = 336: the chat narrows so the page keeps its 640.
    await waitFor(() => expect(screen.getByRole('separator', { name: 'Resize SADE AI' })).toHaveAttribute('aria-valuenow', '336'));
    expect(push()).toBe('344px');
    setScreen(900);
    // Not even the narrowest chat fits beside the page: it lies over the page and the page keeps its width.
    await waitFor(() => expect(push()).toBe('0px'));
  } finally {
    setScreen(before);
  }
}, 20_000);

it('offers a connected local model in free-only mode and says the question stays inside the network', async () => {
  const cfg = structuredClone(MOCK_AI_CONFIG);
  Object.assign(cfg.providers[3]!, { state: 'connected', model: 'qwen3:8b', base_url: 'http://host.docker.internal:11434/v1', local_endpoint: true });
  Object.assign(cfg.providers[1]!, { state: 'connected' });
  server.use(http.get('/api/v1/ai/config', () => HttpResponse.json(cfg)));
  renderApp('/inventory', { lang: 'en' });
  fireEvent.click(await screen.findByRole('button', { name: 'Open SADE AI chat' }));
  const model = await screen.findByRole('combobox', { name: 'Model' });
  expect(within(model).getAllByRole('option').map(o => o.textContent)).toEqual(['gemini-3.5-flash-lite (Gemini)', 'qwen3:8b (Local)']);
  fireEvent.change(model, { target: { value: 'openai_compatible|qwen3:8b' } });
  expect(screen.getByText('Your question and analysis summary go only to your own model server.')).toBeInTheDocument();
}, 20_000);

it('lets the chat pick any registered model of a connected provider when free-only mode is off', async () => {
  const cfg = structuredClone(MOCK_AI_CONFIG);
  cfg.free_only = false;
  Object.assign(cfg.providers[1]!, { state: 'connected', model: 'gpt-4.1-mini', extra_models: ['gpt-4.1'] });
  Object.assign(cfg.providers[0]!, { extra_models: ['gemini-3.5-pro'] });
  server.use(http.get('/api/v1/ai/config', () => HttpResponse.json(cfg)));
  const posts: Record<string, unknown>[] = [];
  server.use(http.post('/api/v1/ai/chat', async ({ request }) => {
    posts.push(await request.json() as Record<string, unknown>);
    return HttpResponse.json({ answer: 'ok', chat_id: 'chat-' + '9'.padStart(32, '0'), provider: 'openai', model: 'gpt-4.1', api_links: [] });
  }));
  renderApp('/inventory', { lang: 'en' });
  fireEvent.click(await screen.findByRole('button', { name: 'Open SADE AI chat' }));
  // The panel remounts once the current run is known; pick the model after that.
  await waitFor(() => expect(screen.getByRole('textbox', { name: 'Ask about this analysis' })).toBeEnabled(), { timeout: 5000 });
  const model = screen.getByRole('combobox', { name: 'Model' });
  expect(within(model).getAllByRole('option').map(o => o.textContent)).toEqual([
    'gemini-3.5-flash-lite (Gemini)', 'gemini-3.5-pro (Gemini)', 'gpt-4.1-mini (OpenAI)', 'gpt-4.1 (OpenAI)']);
  fireEvent.change(model, { target: { value: 'openai|gpt-4.1' } });
  fireEvent.change(screen.getByRole('textbox', { name: 'Ask about this analysis' }), { target: { value: 'Hi' } });
  fireEvent.click(screen.getByRole('button', { name: 'Ask' }));
  await waitFor(() => expect(posts[0]).toMatchObject({ provider: 'openai', model: 'gpt-4.1' }));
}, 20_000);

it('saves other model IDs of a provider from AI settings', async () => {
  let saved: Record<string, unknown> | undefined;
  server.use(http.put('/api/v1/ai/providers/gemini', async ({ request }) => {
    saved = await request.json() as Record<string, unknown>;
    return HttpResponse.json({ ...MOCK_AI_CONFIG.providers[0], extra_models: saved.extra_models });
  }));
  renderApp('/ai-configuration', { lang: 'en' });
  fireEvent.change(await screen.findByLabelText(/Other model IDs/), { target: { value: 'gemini-3.5-pro, gemini-3.5-flash ,' } });
  fireEvent.click(screen.getByRole('button', { name: 'Save provider' }));
  await waitFor(() => expect(saved).toMatchObject({ model: 'gemini-3.5-flash-lite', extra_models: ['gemini-3.5-pro', 'gemini-3.5-flash'] }));
}, 20_000);

it('in free-only mode lists every model of the key but only the free one can be picked', async () => {
  // As the server marks them: free-only mode runs only gemini-3.5-flash-lite on Gemini.
  server.use(http.post('/api/v1/ai/providers/gemini/models', () => HttpResponse.json({ free_only: true, models: [
    { id: 'gemini-3.5-flash-lite', allowed: true }, { id: 'gemini-3.8-flash', allowed: false }, { id: 'gemma-4', allowed: false }] })));
  renderApp('/ai-configuration', { lang: 'en' });
  const model = await screen.findByRole('combobox', { name: 'Model' }, { timeout: 10_000 });
  expect(within(model).getByRole('option', { name: 'gemini-3.5-flash-lite' })).toBeEnabled();
  for (const id of ['gemini-3.8-flash', 'gemma-4']) expect(within(model).getByRole('option', { name: `${id} (free-only mode)` })).toBeDisabled();
}, 20_000);

it('lists the models the saved key can use, so a model is picked instead of typed', async () => {
  let saved: Record<string, unknown> | undefined;
  server.use(
    http.post('/api/v1/ai/providers/gemini/models', () => HttpResponse.json({ free_only: false, models: [
      { id: 'gemini-3.5-flash-lite', allowed: true }, { id: 'gemini-3.8-flash', allowed: true }, { id: 'gemma-4', allowed: true }] })),
    http.put('/api/v1/ai/providers/gemini', async ({ request }) => {
      saved = await request.json() as Record<string, unknown>;
      return HttpResponse.json({ ...MOCK_AI_CONFIG.providers[0], extra_models: saved.extra_models });
    }),
  );
  renderApp('/ai-configuration', { lang: 'en' });
  await screen.findByRole('combobox', { name: 'Model' }, { timeout: 10_000 });
  fireEvent.click(await screen.findByRole('checkbox', { name: 'gemma-4' }));
  fireEvent.click(screen.getByRole('button', { name: 'Save provider' }));
  await waitFor(() => expect(saved).toMatchObject({ model: 'gemini-3.5-flash-lite', extra_models: ['gemma-4'] }));
}, 20_000);

it('opens the chat as it was after a page reload: open, and the last conversation of this run', async () => {
  const store = new Map<string, string>([['sade-chat-state', JSON.stringify({ open: true, collapsed: false, chatId: 'chat-' + '7'.padStart(32, '0'), runId: 'run-20261106-0900' })]]);
  vi.stubGlobal('localStorage', { getItem: (k: string) => store.get(k) ?? null, setItem: (k: string, v: string) => void store.set(k, v), removeItem: (k: string) => void store.delete(k) });
  mockChats.push({ id: 'chat-' + '7'.padStart(32, '0'), run_id: 'run-20261106-0900', check_id: null, title: 'Earlier question', turns: 1,
    updated_at: '2026-11-25T00:00:00Z', items: [{ question: 'Earlier question', answer: 'Earlier answer', provider: 'gemini', model: 'gemini-3.5-flash-lite', api_links: [], created_at: '2026-11-25T00:00:00Z' }] });
  try {
    renderApp('/inventory', { lang: 'en' });
    expect(await screen.findByRole('complementary', { name: 'SADE AI' })).toBeVisible();
    expect(await screen.findByText('Earlier answer', {}, { timeout: 5000 })).toBeVisible();
  } finally {
    vi.unstubAllGlobals();
  }
}, 20_000);

it('shows the impact without the service-map controls', async () => {
  const ref = 'b3JkZXItc2VydmljZTpQT1NUOi9hcGkvb3JkZXJz';   // order-service POST /api/orders
  renderApp('/flows?mode=api&api=' + ref + '&impact=1', { lang: 'en' });
  await waitFor(() => expect(document.querySelector('[data-node]')).not.toBeNull());
  expect(screen.queryByRole('button', { name: 'Sensitive Data Exposure Paths' })).toBeNull();
  expect(screen.queryByRole('group', { name: 'Layers' })).toBeNull();
  expect(screen.queryByRole('button', { name: 'API direct relations' })).toBeNull();
}, 20_000);

it('says so when nothing is linked to the API, instead of one box on an empty canvas', async () => {
  server.use(http.get('/api/v1/apis/:ref/impact', () => HttpResponse.json({ flow_available: true, upstream: [], downstream: [], tables: [], service_level: [], external_count: 0, sensitive: [] })));
  renderApp('/flows?mode=api&api=b3JkZXItc2VydmljZTpQT1NUOi9hcGkvb3JkZXJz&impact=1', { lang: 'en' });
  expect(await screen.findByText('No API or DB table is linked to this API. Code and logs show no calls to or from it.')).toBeInTheDocument();
  expect(document.querySelector('[data-node]')).toBeNull();
}, 20_000);

it('reveals the API and moves focus to its title when the answer links to the open API', async () => {
  const path = '/api/orders';
  const ref = 'b3JkZXItc2VydmljZTpQT1NUOi9hcGkvb3JkZXJz';
  server.use(http.post('/api/v1/ai/chat', () => HttpResponse.json({
    answer: path, chat_id: 'chat-' + '4'.padStart(32, '0'), provider: 'gemini', model: 'gemini-3.5-flash-lite',
    api_links: [{ start: 0, end: path.length, api_ref: ref }],
  })));
  renderApp('/apis/' + ref + '?run_id=run-20261106-0900');
  fireEvent.click(await screen.findByRole('button', { name: 'Open SADE AI chat' }));
  await waitFor(() => expect(screen.getByRole('textbox', { name: 'Ask about this analysis' })).toBeEnabled());
  fireEvent.change(screen.getByRole('textbox', { name: 'Ask about this analysis' }), { target: { value: 'Where is this API?' } });
  fireEvent.click(screen.getByRole('button', { name: 'Ask' }));
  fireEvent.click(await screen.findByRole('link', { name: path }));
  expect(await screen.findByRole('button', { name: 'Expand SADE AI' })).toBeVisible();
  const heading = await within(screen.getByRole('main')).findByRole('heading', { level: 1, name: /\/api\/orders/ });
  await waitFor(() => expect(heading).toContainElement(document.activeElement as HTMLElement));
  fireEvent.click(screen.getByRole('button', { name: 'Expand SADE AI' }));
  expect(await screen.findByRole('link', { name: path })).toBeVisible();
}, 20_000);
