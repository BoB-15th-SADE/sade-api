import { fireEvent, screen, waitFor } from '@testing-library/react';
import { http, HttpResponse } from 'msw/http';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { API_DETAILS } from '../mocks/data';
import { renderApp } from '../test/render';
import { server } from '../test/setup';

vi.mock('./public-demo', async importOriginal => ({ ...await importOriginal<typeof import('./public-demo')>(), publicDemo: true }));

beforeEach(() => vi.stubEnv('VITE_PUBLIC_BANK_DEMO', 'true'));
afterEach(() => vi.unstubAllEnvs());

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
  const link = await screen.findByRole('link', { name: 'SADE GitHub' });
  expect(link).toHaveAttribute('href', 'https://github.com/BoB-15th-SADE/sade-api');
  expect(submissions).toBe(1);
});
