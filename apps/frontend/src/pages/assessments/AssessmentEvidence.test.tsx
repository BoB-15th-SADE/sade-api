import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { http, HttpResponse } from 'msw/http';
import { expect, it, vi } from 'vitest';
import { renderApp } from '../../test/render';
import { server } from '../../test/setup';

const root = '/api/v1/assessment-evidence';

// The evidence workspace is not on the Assessment screen now (findings only). Unskip when it returns.
it.skip('lets a reviewer upload a document, approve a page for AI, link it, and save a separate judgment', async () => {
  const document = {
    id: 'doc-1', filename: 'example.pdf', kind: 'procedure', scope: 'Company', version: '', period: '',
    uploader: 'reviewer', uploaded_at: '2026-11-25T00:00:00Z',
  };
  const suggestion = { check_id: '3.1.4-1', page: 1, quote: 'Extracted text', note: 'Relevant excerpt' };
  const link = { id: 'link-1', document_id: document.id, ...suggestion, linked_by: 'reviewer', linked_at: document.uploaded_at };
  const state = { documents: [] as unknown[], links: [] as unknown[], reviews: [] as unknown[] };
  let modelCalls = 0;
  // Inspect multipart before Node's fetch mock converts jsdom File objects to strings.
  const file = new File(['test'], document.filename, { type: 'application/pdf' });
  const originalFetch = globalThis.fetch;
  vi.spyOn(globalThis, 'fetch').mockImplementation((url, init) => {
    if (new URL(String(url)).pathname === root && init?.method === 'POST') {
      const body = init.body as FormData;
      expect(new Headers(init.headers).get('Authorization')).toBe('Bearer local-test-token');
      expect(body.get('kind')).toBe('procedure');
      expect(body.get('file')).toBe(file);
      state.documents.push(document);
      return Promise.resolve(HttpResponse.json(document, { status: 201 }));
    }
    return originalFetch(url, init);
  });
  server.use(
    http.get(root + '/availability', () => HttpResponse.json({ enabled: true })),
    http.get(root, ({ request }) => {
      expect(request.headers.get('Authorization')).toBe('Bearer local-test-token');
      return HttpResponse.json(state);
    }),
    http.get(root + '/doc-1/pages', () => HttpResponse.json({ pages: [{ page: 1, text: suggestion.quote }] })),
    http.post(root + '/doc-1/suggestions', async ({ request }) => {
      modelCalls++;
      expect(await request.json()).toEqual({ pages: [1] });
      return HttpResponse.json({ suggestions: [suggestion] });
    }),
    http.post(root + '/links', async ({ request }) => {
      expect(await request.json()).toEqual({ document_id: document.id, check_id: suggestion.check_id, page: 1, quote: suggestion.quote });
      state.links.push(link);
      return HttpResponse.json(link, { status: 201 });
    }),
    http.post(root + '/reviews/3.1.4-1', async ({ request }) => {
      const body = await request.json() as Record<string, unknown>;
      expect(body).toEqual({ status: 'satisfied', reason: 'Approved', link_ids: ['link-1'], base_version: 0 });
      const review = { ...body, check_id: suggestion.check_id, reviewer: 'reviewer', reviewed_at: document.uploaded_at, version: 1 };
      state.reviews.push(review);
      return HttpResponse.json(review);
    }),
  );

  renderApp('/assessments?view=company', { lang: 'en' });
  fireEvent.click(await screen.findByRole('button', { name: 'Add evidence' }));
  fireEvent.change(screen.getByLabelText('Reviewer token'), { target: { value: 'local-test-token' } });
  fireEvent.click(screen.getByRole('button', { name: 'Open evidence workspace' }));
  fireEvent.change(await screen.findByLabelText('Evidence PDF'), { target: { files: [file] } });
  fireEvent.change(screen.getByLabelText('Evidence scope'), { target: { value: document.scope } });
  fireEvent.submit(screen.getByRole('button', { name: 'Upload evidence' }).closest('form')!);
  const startAI = await screen.findByRole('button', { name: 'Suggest evidence links' });
  expect(startAI).toBeDisabled();
  expect(modelCalls).toBe(0);
  fireEvent.click(screen.getByRole('checkbox', { name: 'Page 1' }));
  fireEvent.click(startAI);
  fireEvent.click(await screen.findByRole('button', { name: 'Link suggested evidence' }));
  const review = await screen.findByRole('form', { name: 'Evidence review' });
  expect(within(review).getByText('Not yet reviewed')).toBeVisible();
  fireEvent.click(within(review).getByRole('checkbox', { name: /example\.pdf/ }));
  fireEvent.change(within(review).getByLabelText('Review outcome'), { target: { value: 'satisfied' } });
  fireEvent.change(within(review).getByLabelText('Review reason'), { target: { value: 'Approved' } });
  fireEvent.click(within(review).getByRole('button', { name: 'Save review' }));
  await waitFor(() => expect(within(screen.getByRole('form', { name: 'Evidence review' }))
    .getByRole('status')).toHaveTextContent('Satisfied, reviewer'));
  expect(modelCalls).toBe(1);
});
