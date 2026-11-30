import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { http, HttpResponse } from 'msw/http';
import { describe, expect, it } from 'vitest';
import { renderApp } from '../../test/render';
import { server } from '../../test/setup';
import 'elkjs/lib/elk.bundled.js';

const MISSED = {
  checked: 40, truncated: false, provider: 'gemini', model: 'm',
  items: [{ api_ref: 'r1', service: 'order-service', method: 'POST', path: '/api/orders', direction: 'request', field: 'refundAccountHolder',
    name: 'refundAccountHolder', label: 'name', reason: '예금주 이름' }],
};

function fakeRedAgent() {
  const sent: Record<string, unknown> = {};
  server.use(
    http.post('/api/v1/red-agent/missed-fields', () => HttpResponse.json(MISSED)),
    http.post('/api/v1/red-agent/review', async ({ request }) => {
      sent.review = await request.json();
      return HttpResponse.json({ label: 'card_number', provider: 'gemini', model: 'm',
        findings: [{ title: '카드번호가 외부로 나감', risk: 'PG로 원문 전달', fix: '토큰화', places: [3] }] });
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
    fireEvent.click(await screen.findByRole('button', { name: 'Red Agent' }));
    const panel = within(await screen.findByRole('complementary', { name: 'Details' }));
    fireEvent.click(panel.getByRole('button', { name: 'Check fields' }));
    expect(await panel.findByText('예금주 이름')).toBeInTheDocument();
    expect(panel.getByText('1 of 40 unmarked fields look sensitive.')).toBeInTheDocument();
    expect(panel.getAllByText('AI judgment').length).toBeGreaterThan(0);
    await waitFor(() => expect(panel.getByRole('button', { name: 'Add to Data Types' })).toBeEnabled());
    fireEvent.click(panel.getByRole('button', { name: 'Add to Data Types' }));
    await waitFor(() => expect(sent.rules).toBeDefined());
    const body = sent.rules as { custom_rules: { type_id: string; mode: string; names: string[] }[]; enabled_types: string[] };
    expect(body.custom_rules.some(r => r.type_id === 'name' && r.mode === 'field' && r.names.includes('refundAccountHolder'))).toBe(true);
    expect(body.enabled_types).toContain('name');
    expect(await panel.findByRole('button', { name: 'Added' })).toBeDisabled();
  }, 30_000);

  it('reviews the chosen data type and picks a place of a finding', async () => {
    const sent = fakeRedAgent();
    renderApp('/flows?data=card_number');
    fireEvent.click(await screen.findByRole('button', { name: 'Red Agent' }));
    const panel = within(await screen.findByRole('complementary', { name: 'Details' }));
    fireEvent.click(await panel.findByRole('button', { name: 'Review Card number flow' }));
    expect(await panel.findByText('카드번호가 외부로 나감')).toBeInTheDocument();
    expect(sent.review).toEqual({ label: 'card_number' });
    // The finding's place is the outside call; picking it marks that leaf in the tree.
    fireEvent.click(panel.getByRole('button', { name: 'POST /payments' }));
    expect(await screen.findByRole('button', { name: 'Shared: pay.example-pg.com:443', pressed: true })).toBeInTheDocument();
  }, 30_000);
});
