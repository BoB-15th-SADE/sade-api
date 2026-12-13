import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { http, HttpResponse } from 'msw/http';
import { describe, expect, it } from 'vitest';
import { renderApp } from '../../test/render';
import { server } from '../../test/setup';

const MISSED = {
  checked: 40, truncated: false, provider: 'gemini', model: 'm',
  items: [{ label: 'name', field: 'refundAccountHolder', part: 'body', resource: 'orders', name: 'refundAccountHolder', reason: '예금주 이름',
    apis: [{ api_ref: 'r1', service: 'order-service', method: 'POST', path: '/api/orders', direction: 'request' },
      { api_ref: 'r2', service: 'payment-service', method: 'POST', path: '/payments', direction: 'request' }] }],
};

async function openChat() {
  renderApp('/flows', { lang: 'en' });
  fireEvent.click(await screen.findByRole('button', { name: 'Open SADE AI chat' }, { timeout: 15_000 }));
  // The panel remounts once the current run is known, so look it up after that.
  await waitFor(() => expect(screen.getByRole('textbox', { name: 'Ask about this analysis' })).toBeEnabled(), { timeout: 10_000 });
  return within(screen.getByRole('complementary', { name: 'SADE AI' }));
}

function send(question: string) {
  fireEvent.change(screen.getByRole('textbox', { name: 'Ask about this analysis' }), { target: { value: question } });
  fireEvent.click(screen.getByRole('button', { name: 'Ask' }));
}

describe('Red Agent in the SADE AI chat', () => {
  it('finds missed fields from the quick action and adds one to the Data Types field rule of its type', async () => {
    const sent: Record<string, unknown> = {};
    server.use(
      http.post('/api/v1/red-agent/missed-fields', () => HttpResponse.json(MISSED)),
      http.put('/api/v1/rules/sensitive', async ({ request }) => {
        sent.rules = await request.json();
        return HttpResponse.json({ version: 2, read_only: false, applies_to: [], not_applied_to: [], types: [], jobs: [] });
      }),
    );
    const chat = await openChat();
    fireEvent.click(chat.getByRole('button', { name: 'Find missed personal data fields' }));
    expect(await chat.findByText('2 APIs, 예금주 이름')).toBeInTheDocument();
    expect(chat.getByText('1 of 40 fields')).toBeInTheDocument();
    expect(chat.getByRole('button', { name: /refundAccountHolder\s*→\s*Name/ })).toBeInTheDocument();
    await waitFor(() => expect(chat.getByRole('button', { name: 'Add' })).toBeEnabled());
    fireEvent.click(chat.getByRole('button', { name: 'Add' }));
    await waitFor(() => expect(sent.rules).toBeDefined());
    const body = sent.rules as { custom_rules: { type_id: string; mode: string; names: string[] }[]; enabled_types: string[] };
    expect(body.custom_rules.some(r => r.type_id === 'name' && r.mode === 'field' && r.names.includes('refundAccountHolder'))).toBe(true);
    expect(await chat.findByRole('button', { name: 'Added' })).toBeDisabled();
  }, 40_000);

  it('keeps a slow field check before later questions, pending replies and repeated checks even after collapse', async () => {
    let finishCheck!: () => void, finishChat!: () => void;
    const fields = new Promise<void>(resolve => { finishCheck = resolve; });
    const answer = new Promise<void>(resolve => { finishChat = resolve; });
    let calls = 0;
    server.use(
      http.post('/api/v1/red-agent/missed-fields', async () => {
        calls++;
        await fields;
        return HttpResponse.json({ ...MISSED, checked: 39 + calls });
      }),
      http.post('/api/v1/ai/chat', async () => {
        await answer;
        return HttpResponse.json({ answer: 'Here are the details.', api_links: [], chat_id: 'chat-' + '1'.repeat(32) });
      }),
    );
    const chat = await openChat();
    const log = chat.getByRole('log');
    const check = chat.getByRole('button', { name: 'Find missed personal data fields' });
    fireEvent.click(check);
    send('Which APIs?');
    expect(log).toHaveTextContent(/Checking fields….*Which APIs\?.*AI is answering…/);
    finishCheck();
    await chat.findByText('1 of 40 fields');
    expect(log).toHaveTextContent(/1 of 40 fields.*Which APIs\?.*AI is answering…/);
    fireEvent.click(check);
    await chat.findByText('1 of 41 fields');
    finishChat();
    await chat.findByText('Here are the details.');
    expect(log).toHaveTextContent(/1 of 40 fields.*Which APIs\?.*Here are the details\..*1 of 41 fields/);
    fireEvent.click(chat.getByRole('button', { name: 'Collapse SADE AI' }));
    fireEvent.click(screen.getByRole('button', { name: 'Expand SADE AI' }));
    expect(screen.getByRole('log')).toHaveTextContent(/1 of 40 fields.*Here are the details\..*1 of 41 fields/);
    expect(calls).toBe(2);
  }, 30_000);

  it('clears field checks on a new chat and when switching to a saved conversation', async () => {
    server.use(http.post('/api/v1/red-agent/missed-fields', () => HttpResponse.json(MISSED)));
    const chat = await openChat();
    send('Original question');
    await chat.findByText('분석 결과를 기준으로 답변합니다.');
    const start = chat.getByRole('button', { name: 'New conversation' });
    fireEvent.click(start);
    const check = chat.getByRole('button', { name: 'Find missed personal data fields' });
    fireEvent.click(check);
    await chat.findByText('1 of 40 fields');
    expect(start).toBeEnabled();
    fireEvent.click(start);
    expect(chat.queryByRole('region', { name: 'Missed fields' })).toBeNull();
    fireEvent.click(check);
    await chat.findByText('1 of 40 fields');
    fireEvent.click(chat.getByRole('button', { name: 'Previous conversations' }));
    fireEvent.click(await chat.findByRole('button', { name: /^Original question/ }));
    await chat.findByText('분석 결과를 기준으로 답변합니다.');
    expect(chat.queryByRole('region', { name: 'Missed fields' })).toBeNull();
  }, 30_000);

  it('cancels an unfinished field check before another conversation starts', async () => {
    let signal: AbortSignal | undefined;
    let release!: () => void;
    const hold = new Promise<void>(resolve => { release = resolve; });
    server.use(http.post('/api/v1/red-agent/missed-fields', async ({ request }) => {
      signal = request.signal;
      await hold;
      return HttpResponse.json(MISSED);
    }));
    const chat = await openChat();
    fireEvent.click(chat.getByRole('button', { name: 'Find missed personal data fields' }));
    await waitFor(() => expect(signal?.aborted).toBe(false));
    fireEvent.click(chat.getByRole('button', { name: 'New conversation' }));
    release();
    await waitFor(() => expect(signal?.aborted).toBe(true));
    send('A different question');
    await chat.findByText('분석 결과를 기준으로 답변합니다.');
    expect(chat.queryByRole('region', { name: 'Missed fields' })).toBeNull();
  }, 30_000);
});
