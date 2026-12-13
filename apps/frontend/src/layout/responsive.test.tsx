import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import { renderApp } from '../test/render';
import '../pages/management/DataTypesPage';
import '../pages/policy/AccessScopePage';

// jsdom does not lay out CSS. Exercise the same media condition and resize events at exact widths.
function viewport(width: number) {
  const listeners = new Set<() => void>();
  vi.stubGlobal('innerWidth', width);
  vi.stubGlobal('matchMedia', (media: string) => ({
    media, get matches() { return window.innerWidth < 900; },
    addEventListener: (_type: string, listener: () => void) => listeners.add(listener),
    removeEventListener: (_type: string, listener: () => void) => listeners.delete(listener),
  }));
  return (next: number) => act(() => {
    vi.stubGlobal('innerWidth', next);
    listeners.forEach(listener => listener());
  });
}
afterEach(() => vi.unstubAllGlobals());

it.each([519, 899])('opens Rules and Connect in reachable popups at %ipx media width', async width => {
  viewport(width); renderApp('/overview');
  const nav = within(screen.getByRole('navigation', { name: 'Main navigation' }));
  for (const name of ['Overview']) {
    const link = nav.getByRole('link', { name: new RegExp('^' + name) });
    expect(link).toHaveAccessibleName();
    expect(within(link).getByText(name)).toHaveClass('max-[900px]:sr-only');
  }
  const ai = nav.getByRole('button', { name: 'SADE AI' });
  fireEvent.click(ai);
  const aiPopup = await screen.findByRole('dialog', { name: 'SADE AI' });
  expect(within(aiPopup).getByRole('link', { name: 'Action list' })).toHaveAttribute('href', '/assessments');
  expect(within(aiPopup).getByRole('link', { name: 'Configuration' })).toHaveAttribute('href', '/ai-configuration');
  fireEvent.keyDown(aiPopup, { key: 'Escape' });
  await waitFor(() => expect(screen.queryByRole('dialog', { name: 'SADE AI' })).toBeNull());
  await waitFor(() => expect(ai).toHaveFocus());
  const apis = nav.getByRole('button', { name: 'APIs' });
  fireEvent.click(apis);
  const apiPopup = await screen.findByRole('dialog', { name: 'APIs' });
  expect(within(apiPopup).getByRole('link', { name: /^Inventory/ })).toHaveAttribute('href', '/inventory');
  expect(within(apiPopup).getByRole('link', { name: 'Flows' })).toHaveAttribute('href', '/flows');
  fireEvent.keyDown(apiPopup, { key: 'Escape' });
  await waitFor(() => expect(screen.queryByRole('dialog', { name: 'APIs' })).toBeNull());
  await waitFor(() => expect(apis).toHaveFocus());
  const rules = nav.getByRole('button', { name: 'Rules' });
  expect(rules).toHaveAccessibleName('Rules');
  fireEvent.click(rules);
  const popup = await screen.findByRole('dialog', { name: 'Rules' });
  expect(within(popup).getByRole('link', { name: 'Data Types' })).toHaveAttribute('href', '/datatypes');
  expect(within(popup).getByRole('link', { name: 'Access Scope' })).toHaveAttribute('href', '/scoperules');
  expect(rules).toHaveAttribute('aria-expanded', 'true');
  fireEvent.keyDown(popup, { key: 'Escape' });
  await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Rules' })).toBeNull());
  await waitFor(() => expect(rules).toHaveFocus());
  fireEvent.click(nav.getByRole('button', { name: 'Connect' }));
  const connect = within(await screen.findByRole('dialog', { name: 'Connect' }));
  for (const [name, href] of [['Log Sources', '/logs'], ['Specifications', '/specs'], ['Source Code', '/code']]) {
    // The name is followed by the connection dot's state.
    expect(connect.getByRole('link', { name: new RegExp('^' + name) })).toHaveAttribute('href', href);
  }
});

it.each([['Data Types', 'Data Types'], ['Access Scope', 'Access Scope']])('navigates directly to %s at 519px and closes the popup', async (name, heading) => {
  viewport(519); renderApp('/overview');
  fireEvent.click(screen.getByRole('button', { name: 'Rules' }));
  const popup = within(await screen.findByRole('dialog', { name: 'Rules' }));
  fireEvent.click(popup.getByRole('link', { name }));
  expect(await screen.findByRole('heading', { level: 1, name: heading })).toBeInTheDocument();
  expect(screen.queryByRole('dialog', { name: 'Rules' })).toBeNull();
});

it.each([900, 1280])('retains the inline desktop Rules accordion at %ipx', async width => {
  viewport(width); renderApp('/overview');
  const nav = within(screen.getByRole('navigation', { name: 'Main navigation' }));
  expect(nav.queryByRole('link', { name: 'Data Types' })).toBeNull();
  fireEvent.click(nav.getByRole('button', { name: 'Rules' }));
  expect(nav.getByRole('link', { name: 'Data Types' })).toBeInTheDocument();
  expect(nav.getByRole('link', { name: 'Access Scope' })).toBeInTheDocument();
  expect(screen.queryByRole('dialog')).toBeNull();
});

it('switches cleanly across the 900px breakpoint without leaving a popup or duplicate links', async () => {
  const resize = viewport(1280); renderApp('/overview');
  const nav = within(screen.getByRole('navigation', { name: 'Main navigation' }));
  fireEvent.click(nav.getByRole('button', { name: 'Rules' }));
  expect(nav.getByRole('link', { name: 'Data Types' })).toBeInTheDocument();
  resize(519);
  expect(screen.queryByRole('dialog')).toBeNull();
  fireEvent.click(nav.getByRole('button', { name: 'Rules' }));
  await screen.findByRole('dialog', { name: 'Rules' });
  resize(1280);
  expect(screen.queryByRole('dialog')).toBeNull();
  fireEvent.click(nav.getByRole('button', { name: 'Rules' }));
  expect(nav.getAllByRole('link', { name: 'Data Types' })).toHaveLength(1);
});
