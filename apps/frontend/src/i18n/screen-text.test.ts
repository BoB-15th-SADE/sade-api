// Screen text uses one mark for an empty or unknown value, the em dash, and never joins values with a
// middle dot (api.md v1.6.3). The en dash is out too, so it cannot stand in for the em dash.
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { API_DETAILS } from '../mocks/data';
import { pressTab, renderApp } from '../test/render';

const BANNED = [
  ['en dash', '–'],
  ['middle dot', '·'],
] as const;

// Source, dictionaries, fake answers and the page itself, as written.
const files: Record<string, string> = {
  ...import.meta.glob<string>(['/src/**/*.{ts,tsx,json,css}', '/index.html'], { query: '?raw', import: 'default', eager: true }),
};

const found = (text: string) => BANNED.filter(([, ch]) => text.includes(ch)).map(([name]) => name);

describe('screen text marks', () => {
  it('reads every file it should', () => {
    expect(Object.keys(files)).toEqual(expect.arrayContaining(['/src/i18n/ko.json', '/src/i18n/ko.extra.json', '/src/components/values.tsx', '/index.html']));
  });

  it('has no en dash or middle dot in source, dictionaries or fake data', () => {
    const lines = Object.entries(files).flatMap(([path, text]) =>
      text.split('\n').flatMap((line, i) => (found(line).length ? [`${path}:${i + 1} ${found(line).join(', ')}`] : [])),
    );
    expect(lines).toEqual([]);
  });

  it.each(['en', 'ko'] as const)('has none on the rendered screens either (%s)', async lang => {
    const api = API_DETAILS.find(a => a.path_template === '/api/orders')!;
    const detail = renderApp(`/apis/${api.api_ref}`, { lang });
    await waitFor(() => expect(screen.getAllByRole('tab')).toHaveLength(3));
    const texts = [document.body.textContent!];
    for (const tab of screen.getAllByRole('tab').slice(1)) {
      pressTab(tab);
      await waitFor(() => expect(tab).toHaveAttribute('aria-selected', 'true'));
      texts.push(document.body.textContent!);
    }
    detail.unmount();

    renderApp('/flows', { lang });
    await screen.findByRole('list', { name: lang === 'ko' ? '요약' : 'Summary' });
    const order = await waitFor(() => {
      const el = document.querySelector<HTMLElement>('[data-node="svc:order-service"]');
      expect(el).not.toBeNull();
      return el!;
    });
    texts.push(document.body.textContent!);
    fireEvent.click(order);
    await screen.findByRole('heading', { level: 3, name: 'order-service' });
    texts.push(document.body.textContent!);
    for (const text of texts) expect(found(text)).toEqual([]);
  }, 20_000);
});
