import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { http, HttpResponse } from 'msw/http';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { API_DETAILS } from '../mocks/data';
import { renderApp } from '../test/render';
import { server } from '../test/setup';

vi.mock('./public-demo', async importOriginal => ({ ...await importOriginal<typeof import('./public-demo')>(), publicDemo: true }));

beforeEach(() => vi.stubEnv('VITE_PUBLIC_BANK_DEMO', 'true'));
afterEach(() => vi.unstubAllEnvs());

it('lets a first-time visitor choose a language and theme on a deep link and replay a skipped tour', async () => {
  const view = renderApp('/logs');
  const guide = () => within(screen.getByRole('dialog'));
  await screen.findByRole('dialog');
  expect(guide().getByRole('heading', { name: 'Choose your language' })).toBeVisible();
  fireEvent.click(screen.getByRole('button', { name: '한국어' }));
  fireEvent.click(guide().getByRole('button', { name: '다음 단계' }));
  expect(await screen.findByRole('heading', { name: '편안한 화면을 골라주세요' })).toBeVisible();
  const theme = document.querySelector<HTMLButtonElement>('[data-tour-anchor=theme]')!;
  const before = document.documentElement.classList.contains('dark');
  fireEvent.click(theme);
  expect(document.documentElement.classList.contains('dark')).toBe(!before);
  fireEvent.click(guide().getByRole('button', { name: '건너뛰기' }));
  expect(screen.queryByRole('dialog')).toBeNull();
  expect(document.querySelector('[data-tour-anchor=chat]')).toBeInTheDocument();
  view.unmount();
  renderApp('/overview');
  expect(screen.queryByRole('dialog')).toBeNull();
  fireEvent.click(screen.getByRole('button', { name: 'Guided tour' }));
  await screen.findByRole('dialog');
  expect(guide().getByRole('heading', { name: 'Choose your language' })).toBeVisible();
  fireEvent.keyDown(document, { key: 'Escape' });
  expect(screen.getByRole('button', { name: 'Guided tour' })).toHaveFocus();
});

it.each([true, false])('shows the welcome banner only on the first visit, dismissed=%s', dismiss => {
  const view = renderApp('/inventory', { lang: 'ko' });
  const banner = screen.getByRole('region', { name: '공개 데모' });
  expect(banner).toHaveTextContent('공개 데모에서는 변경 사항이 저장되지 않습니다.');
  expect(within(banner).getByRole('link', { name: 'GitHub' })).toHaveAttribute('href', '/api/v1/demo/repository');
  if (dismiss) {
    fireEvent.click(within(banner).getByRole('button', { name: '닫기' }));
    expect(banner).not.toBeInTheDocument();
  }
  view.unmount();
  renderApp('/overview');
  expect(screen.queryByRole('region', { name: 'Public demo' })).toBeNull();
});

it('uses the product detail and stateless chat with only this tab’s conversation', async () => {
  const api = API_DETAILS[0]!;
  const requests: Record<string, unknown>[] = [];
  server.use(http.post('/api/v1/demo/chat', async ({ request }) => {
    requests.push(await request.json() as Record<string, unknown>);
    return HttpResponse.json({ answer: 'Reply ' + requests.length });
  }));
  const view = renderApp('/apis/' + api.api_ref);
  expect(await screen.findByRole('tab', { name: 'Priority Evidence' })).toBeVisible();
  expect(screen.getByRole('button', { name: 'Change Owner' })).toBeVisible();
  fireEvent.click(screen.getByRole('button', { name: 'Open SADE AI chat' }));
  const input = await screen.findByRole('textbox', { name: 'Ask about this analysis' });
  await waitFor(() => expect(input).toBeEnabled());
  for (const text of ['First question', 'Second question']) {
    fireEvent.change(input, { target: { value: text } });
    fireEvent.click(screen.getByRole('button', { name: 'Ask' }));
    await screen.findByText('Reply ' + (text === 'First question' ? 1 : 2));
  }
  expect(requests[0]).toMatchObject({ api_ref: api.api_ref, history: [] });
  expect(requests[1]).toMatchObject({ api_ref: api.api_ref, history: [
    { role: 'user', content: 'First question' }, { role: 'assistant', content: 'Reply 1' },
  ] });
  expect(screen.queryByRole('button', { name: 'Previous conversations' })).toBeNull();
  view.unmount();
  renderApp('/apis/' + api.api_ref);
  await screen.findByRole('tab', { name: 'Priority Evidence' });
  expect(screen.queryByText('First question')).toBeNull();
  expect(screen.queryByText('Reply 2')).toBeNull();
});

it('keeps the original CSV page readable with its file picker available', async () => {
  renderApp('/csv');
  expect(await screen.findByRole('heading', { name: 'Upload CSV' })).toBeVisible();
  await screen.findByText(/200 MB each/);
  expect(document.querySelector('input[type=file]')).not.toBeNull();
});

it('allows owner edits and displays the GitHub link only after a server refusal', async () => {
  const api = API_DETAILS[0]!;
  let submissions = 0;
  server.use(http.post('/api/v1/demo/restricted', async ({ request }) => {
    expect(await request.text()).toBe('');
    expect(request.headers.get('Authorization')).toBeNull();
    submissions++;
    return HttpResponse.json({ detail: 'Public demo', repository: 'https://github.com/BoB-15th-SADE/sade-api' }, { status: 403, headers: { 'X-SADE-Demo': 'read-only' } });
  }));
  renderApp('/apis/' + api.api_ref);
  fireEvent.click(await screen.findByRole('button', { name: 'Change Owner' }));
  fireEvent.change(screen.getByLabelText('Owner handles (comma separated)'), { target: { value: '@demo/new' } });
  expect(submissions).toBe(0);
  fireEvent.submit(screen.getByRole('button', { name: 'Save' }).closest('form')!);
  await waitFor(() => expect(submissions).toBe(1));
  const link = within(await screen.findByRole('dialog', { name: 'Public demo' })).getByRole('link', { name: 'GitHub' });
  const message = link.closest('p');
  expect(message?.querySelector('br')?.previousSibling?.textContent).toBe('Changes are not saved in this public demo.');
  expect(message).toHaveTextContent('To try SADE with your own data, get started on GitHub.');
  expect(link).toHaveAttribute('href', 'https://github.com/BoB-15th-SADE/sade-api');
  expect(submissions).toBe(1);
});

it.each(['Escape', 'header', 'footer'])('dismisses only the demo notice via %s and preserves the selected specifications', async dismiss => {
  let denials = 0;
  server.use(http.post('/api/v1/demo/restricted', () => {
    denials++;
    return HttpResponse.json({ repository: 'https://github.com/BoB-15th-SADE/sade-api' },
      { status: 403, headers: { 'X-SADE-Demo': 'read-only' } });
  }));
  renderApp('/specs');
  fireEvent.click(await screen.findByRole('button', { name: 'Add specification' }));
  const editor = await screen.findByRole('dialog', { name: 'Add specification' });
  fireEvent.change(within(editor).getByLabelText('OpenAPI JSON files'), { target: {
    files: ['first.json', 'second.json'].map(name => new File(['{}'], name, { type: 'application/json' })),
  } });
  const service = await within(editor).findByLabelText('Service name for first.json');
  fireEvent.change(service, { target: { value: 'edited-service' } });
  const upload = within(editor).getByRole('button', { name: 'Upload' });
  upload.focus();
  fireEvent.submit(upload.closest('form')!);
  const notice = await screen.findByRole('dialog', { name: 'Public demo' });
  const link = within(notice).getByRole('link', { name: 'GitHub' });
  expect(link).toHaveAttribute('href', 'https://github.com/BoB-15th-SADE/sade-api');
  expect(screen.queryByRole('dialog', { name: 'Add specification' })).toBeNull();
  await waitFor(() => expect(notice).toHaveStyle({ pointerEvents: 'auto' }));
  link.focus();
  expect(link).toHaveFocus();
  if (dismiss === 'Escape') fireEvent.keyDown(link, { key: 'Escape' });
  else fireEvent.click(within(notice).getAllByRole('button', { name: 'Close' })[dismiss === 'header' ? 0 : 1]!);
  await waitFor(() => expect(notice).not.toBeInTheDocument());
  expect(await screen.findByRole('dialog', { name: 'Add specification' })).toBe(editor);
  expect(service).toHaveValue('edited-service');
  expect(within(editor).getByLabelText('Service name for second.json')).toHaveValue('second');
  await waitFor(() => expect(upload).toHaveFocus());
  expect(denials).toBe(1);
});

it('shows source setup without a demo restriction notice before an action', async () => {
  server.use(http.get('/api/logs/status', () => HttpResponse.json({ vector: false, clickhouse: null })));
  renderApp('/logs');
  expect(await screen.findByRole('tab', { name: /Add a source/ })).toBeVisible();
  expect(screen.queryByText(/Preview source setup and field mapping/)).toBeNull();
  expect(screen.queryByRole('dialog', { name: 'Public demo' })).toBeNull();
  expect(screen.queryByText(/The log collector is not running/)).toBeNull();
});

it.each(['syslog', 'kafka', 'csv'])('previews %s mapping and blocks the final save', async source => {
  const writes: string[] = [];
  server.events.on('request:start', ({ request }) => {
    if (request.method !== 'GET') writes.push(new URL(request.url).pathname);
  });
  server.use(http.post('/api/v1/demo/restricted', () => HttpResponse.json(
    { repository: 'https://github.com/BoB-15th-SADE/sade-api' },
    { status: 403, headers: { 'X-SADE-Demo': 'read-only' } },
  )));
  renderApp('/' + source);
  if (source === 'csv') {
    fireEvent.click(await screen.findByRole('button', { name: 'Use a sample CSV' }));
    expect(await screen.findByRole('combobox', { name: 'CSV column for url.path' })).toHaveValue('col:path');
  } else {
    if (source === 'kafka') {
      fireEvent.change(await screen.findByLabelText('Bootstrap servers'), { target: { value: 'broker.invalid:9092' } });
      fireEvent.click(screen.getByRole('button', { name: 'Check connection' }));
      fireEvent.click(await screen.findByRole('checkbox', { name: 'partner.requests' }));
    }
    const preview = await screen.findByRole('button', { name: 'Preview sample messages' });
    await waitFor(() => expect(preview).toBeEnabled());
    fireEvent.click(preview);
    fireEvent.click(await screen.findByRole('button', { name: source === 'kafka' ? 'Map fields (1 message)' : 'Map fields (2 messages)' }));
    expect(screen.getByRole('combobox', { name: 'Message key for url.path' })).toHaveValue('path');
  }
  expect(writes).toEqual([]);
  fireEvent.click(screen.getByRole('button', { name: source === 'csv' ? 'Save and continue' : 'Apply and start storing' }));
  expect(await screen.findByRole('dialog', { name: 'Public demo' })).toBeVisible();
  expect(writes).toEqual(['/api/v1/demo/restricted']);
});
