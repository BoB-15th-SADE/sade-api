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
    renderApp('/flows', { lang: 'en' });
    fireEvent.click(await screen.findByRole('button', { name: 'Open SADE AI chat' }, { timeout: 15_000 }));
    // The panel remounts once the current run is known, so look it up after that.
    await waitFor(() => expect(screen.getByRole('textbox', { name: 'Ask about this analysis' })).toBeEnabled(), { timeout: 10_000 });
    const chat = within(screen.getByRole('complementary', { name: 'SADE AI' }));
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
});
