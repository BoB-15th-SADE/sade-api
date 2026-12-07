import { fireEvent, screen, waitFor } from '@testing-library/react';
import { http, HttpResponse } from 'msw/http';
import { expect, it } from 'vitest';
import { API_DETAILS } from '../../mocks/data';
import { MOCK_AI_CONFIG } from '../../mocks/ai';
import { renderApp } from '../../test/render';
import { server } from '../../test/setup';
import type { AIConfig } from '../../api/ai';

const TARGET = API_DETAILS.find(a => a.path_template === '/api/members/signup')!, REF = TARGET.api_ref;
const config = (): AIConfig => structuredClone(MOCK_AI_CONFIG);
function install(cfg = config()) {
  server.use(http.get('/api/v1/ai/config', () => HttpResponse.json(cfg)));
}

it('has no per-API AI review tab: an API shows its summary, fields and priority evidence', async () => {
  renderApp('/apis/' + REF + '?tab=assessment');
  expect(await screen.findByRole('tab', { name: 'Summary' })).toHaveAttribute('aria-selected', 'true');
  expect(screen.queryByRole('tab', { name: 'Assessment Results' })).toBeNull();
});

it.each(['missing', ''])('does not silently substitute another target for invalid run %s', async run => {
  renderApp('/assessments?run_id=' + run);
  expect(await screen.findByRole('alert')).toHaveTextContent(run ? 'Run is not available' : '422');
  expect(screen.queryByText('Framework checks')).toBeNull();
});

it('saves company context and keeps credential values out of the provider display', async () => {
  install();let saved: unknown;
  server.use(http.put('/api/v1/ai/context', async ({ request }) => { saved = await request.json();return HttpResponse.json({ ...config(), context: { ...config().context, version: 2 } }); }));
  renderApp('/ai-settings');await screen.findByRole('heading', { name: 'Business context' });
  fireEvent.change(screen.getByRole('textbox', { name: 'Company situation' }), { target: { value: 'Public catalogue, private customer data.' } });
  fireEvent.click(screen.getByRole('button', { name: 'Save context' }));
  await waitFor(() => expect(saved).toMatchObject({ base_version: 1, business_context: 'Public catalogue, private customer data.' }));
  expect(screen.getByLabelText('API key')).toHaveValue('');
});

