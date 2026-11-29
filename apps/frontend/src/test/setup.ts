import '@testing-library/jest-dom/vitest';
import { cleanup, configure } from '@testing-library/react';
import { setupServer } from 'msw/node';
import { afterAll, afterEach, beforeAll, vi } from 'vitest';
import { handlers, resetMockState } from '../mocks/handlers';
import type { QueryClient } from '@tanstack/react-query';

export const server = setupServer(...handlers);
export const queryClients = new Set<QueryClient>();

// jsdom lacks these browser APIs; Radix Select and Tooltip call them.
class ResizeObserverStub {
  observe() {}
  unobserve() {}
  disconnect() {}
}
globalThis.ResizeObserver ??= ResizeObserverStub as unknown as typeof ResizeObserver;
// React Flow reads the zoom (m22) from the viewport transform when a node is clicked.
class DOMMatrixReadOnlyStub {
  m22 = 1;
}
globalThis.DOMMatrixReadOnly ??= DOMMatrixReadOnlyStub as unknown as typeof DOMMatrixReadOnly;
Element.prototype.hasPointerCapture ??= () => false;
Element.prototype.releasePointerCapture ??= () => {};
Element.prototype.setPointerCapture ??= () => {};
Element.prototype.scrollIntoView ??= () => {};

// The suite renders many screens in parallel; the 1 s default wait is too tight on a busy machine.
configure({ asyncUtilTimeout: 5_000 });

beforeAll(() => server.listen({ onUnhandledFrame: 'error' }));
afterEach(async () => {
  cleanup();
  await Promise.all([...queryClients].map(client => client.cancelQueries()));
  for (const client of queryClients) client.clear();
  queryClients.clear();
  vi.restoreAllMocks();
  server.resetHandlers();
  server.events.removeAllListeners();
  resetMockState();
  window.localStorage?.clear();
});
afterAll(() => server.close());
