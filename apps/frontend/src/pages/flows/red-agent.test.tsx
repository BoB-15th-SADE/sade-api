import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { http, HttpResponse } from 'msw/http';
import { describe, expect, it } from 'vitest';
import { renderApp } from '../../test/render';
import { server } from '../../test/setup';
import 'elkjs/lib/elk.bundled.js';

const MISSED = {
  checked: 40, truncated: false, provider: 'gemini', model: 'm',
  items: [{ label: 'name', field: 'refundAccountHolder', part: 'body', resource: 'orders', name: 'refundAccountHolder', reason: '예금주 이름',
    apis: [{ api_ref: 'r1', service: 'order-service', method: 'POST', path: '/api/orders', direction: 'request' },
      { api_ref: 'r2', service: 'payment-service', method: 'POST', path: '/payments', direction: 'request' }] }],
};

function fakeRedAgent() {
  const sent: Record<string, unknown> = {};
  server.use(
    http.post('/api/v1/red-agent/missed-fields', () => HttpResponse.json(MISSED)),
    http.post('/api/v1/red-agent/review', async ({ request }) => {
      sent.review = await request.json();
      return HttpResponse.json({ label: 'card_number', provider: 'gemini', model: 'm',
        findings: [{ title: '카드번호 원문 저장', risk: 'payments 테이블에 원문 저장', fix: '토큰화', places: [3] }] });
    }),
    http.put('/api/v1/rules/sensitive', async ({ request }) => {
      sent.rules = await request.json();
      return HttpResponse.json({ version: 2, read_only: false, applies_to: [], not_applied_to: [], types: [], jobs: [] });
    }),
  );
  return sent;
}

describe('Red Agent on the Flows screen', () => {
  it('proposes missed fields and adds one to the Data Types field rule of its type', async () => {
    const sent = fakeRedAgent();
    renderApp('/flows');
    fireEvent.click(await screen.findByRole('button', { name: 'Red Agent' }, { timeout: 15_000 }));
    const panel = within(await screen.findByRole('complementary', { name: 'Details' }));
    fireEvent.click(panel.getByRole('button', { name: 'Check fields' }));
    // One line per field path, grouped under its data type, with the APIs it appears in.
    expect(await panel.findByText(/orders\s*, 2 APIs, 예금주 이름/)).toBeInTheDocument();
    expect(panel.getByRole('button', { name: /refundAccountHolder\s*→\s*Name/ })).toBeInTheDocument();
    expect(panel.getByText('1 of 40 fields')).toBeInTheDocument();
    await waitFor(() => expect(panel.getByRole('button', { name: 'Add' })).toBeEnabled());
    fireEvent.click(panel.getByRole('button', { name: 'Add' }));
    await waitFor(() => expect(sent.rules).toBeDefined());
    const body = sent.rules as { custom_rules: { type_id: string; mode: string; names: string[] }[]; enabled_types: string[] };
    expect(body.custom_rules.some(r => r.type_id === 'name' && r.mode === 'field' && r.names.includes('refundAccountHolder'))).toBe(true);
    expect(body.enabled_types).toContain('name');
    expect(await panel.findByRole('button', { name: 'Added' })).toBeDisabled();
  }, 30_000);

  it('reviews the chosen data type and picks a place of a finding', async () => {
    const sent = fakeRedAgent();
    renderApp('/flows?data=card_number');
    fireEvent.click(await screen.findByRole('button', { name: 'Red Agent' }, { timeout: 15_000 }));
    const panel = within(await screen.findByRole('complementary', { name: 'Details' }));
    fireEvent.click(await panel.findByRole('button', { name: 'Review Card number flow' }));
    expect(await panel.findByText('카드번호 원문 저장')).toBeInTheDocument();
    expect(sent.review).toEqual({ label: 'card_number' });
    // The finding's place is the payments store; picking it opens that line of the table and marks the API.
    fireEvent.click(panel.getByRole('button', { name: 'POST /payments' }));
    expect(await within(screen.getByRole('table')).findByRole('button', { pressed: true })).toHaveTextContent('/payments');
  }, 30_000);
});
