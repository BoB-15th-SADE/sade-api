import type { ReactNode } from 'react';
import { QueryClientProvider, type QueryClient } from '@tanstack/react-query';
import { act, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { queryClients, server } from './setup';
import { AppRoutes, createQueryClient } from '../App';
import { RunProvider } from '../api/run';
import { LangProvider, type Lang } from '../i18n/i18n';
import { TooltipProvider } from '@/components/ui/tooltip';

export function testQueryClient(): QueryClient {
  const qc = createQueryClient();
  queryClients.add(qc);
  qc.setDefaultOptions({ queries: { ...qc.getDefaultOptions().queries, retry: false } });
  return qc;
}

export function Providers({ children, client, lang = 'en' }: { children: ReactNode; client: QueryClient; lang?: Lang }) {
  return (
    <QueryClientProvider client={client}>
      <LangProvider initial={lang}>
        <TooltipProvider>{children}</TooltipProvider>
      </LangProvider>
    </QueryClientProvider>
  );
}

// The whole app at one route, with the fake API behind it.
export function renderApp(path: string, { lang = 'en' as Lang } = {}) {
  const client = testQueryClient();
  const view = render(
    <Providers client={client} lang={lang}>
      <RunProvider>
        <MemoryRouter initialEntries={[path]}>
          <AppRoutes />
        </MemoryRouter>
      </RunProvider>
    </Providers>,
  );
  return { ...view, client };
}

// Observe MSW requests without wrapping its fetch interceptor. Restoring a fetch
// spy while an aborted request is settling can restore the native fetch instead.
export function recordRequests(): () => URL[] {
  const urls: URL[] = [];
  server.events.on('request:start', ({ request }) => urls.push(new URL(request.url)));
  return () => [...urls];
}

// Radix Tabs switch on mouse down, not click.
export function pressTab(tab: HTMLElement) {
  fireEvent.mouseDown(tab, { button: 0 });
}

// Opens a Radix Select by its accessible name and picks an option by its text.
export async function choose(selectName: string, optionName: string | RegExp) {
  fireEvent.keyDown(screen.getByRole('combobox', { name: selectName }), { key: 'Enter' });
  fireEvent.keyDown(await screen.findByRole('option', { name: optionName }), { key: 'Enter' });
}

// The explanation shown for a value (its tooltip), read by focusing the value like a keyboard user.
export async function hintOf(el: HTMLElement): Promise<string> {
  // Radix marks every tooltip trigger with data-state; the element may be a Badge with its own data-slot.
  const trigger = el.closest<HTMLElement>('[data-state]');
  if (!trigger) throw new Error(`no tooltip around "${el.textContent}"`);
  act(() => trigger.focus());
  const tip = await screen.findByRole('tooltip');
  const text = tip.textContent ?? '';
  act(() => trigger.blur());
  return text;
}
