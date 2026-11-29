import { fireEvent, screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { API_DETAILS } from '../mocks/data';
import { renderApp } from '../test/render';
import { NAV } from './nav';

const TOP = NAV.flatMap(n => (n.kind === 'divider' ? [] : [n.label]));

describe('sidebar hierarchy', () => {
  it('draws the primary items large, each with an icon tile', async () => {
    expect(TOP).toEqual(['Overview', 'Connect', 'APIs', 'Rules', 'SADE AI']);
    renderApp('/flows');
    const nav = screen.getByRole('navigation', { name: 'Main navigation' });
    const rows = [
      within(nav).getByRole('link', { name: 'Overview' }),
      within(nav).getByRole('button', { name: 'Connect' }),
      within(nav).getByRole('button', { name: 'APIs' }),
      within(nav).getByRole('button', { name: 'Rules' }),
      within(nav).getByRole('button', { name: 'SADE AI' }),
    ];
    for (const row of rows) {
      expect(row).toHaveClass('h-10', 'text-base', 'font-semibold');
      expect(row.querySelector(':scope > span[aria-hidden]')).toHaveClass('size-7');
    }
  });

  it('keeps every sub-item small and plain, and shows the API count on Inventory', async () => {
    renderApp('/flows');
    const nav = screen.getByRole('navigation', { name: 'Main navigation' });
    fireEvent.click(within(nav).getByRole('button', { name: 'Connect' }));
    for (const name of ['Log Sources', 'Specifications', 'Source Code']) {
      const link = within(nav).getByRole('link', { name });
      expect(link).toHaveClass('h-8', 'text-sm', 'text-nav-sub');
      expect(link).not.toHaveClass('font-semibold');
    }
    const inventory = within(nav).getByRole('link', { name: /Inventory/ });
    // The API count is the plain grey number.
    const count = await within(inventory).findByText(/^\d[\d,]*$/);
    expect(count).toHaveClass('text-xs', 'text-muted-foreground', 'tabular-nums');
    expect(count).not.toHaveClass('rounded-full');
  });

  it('keeps Data Types and Access Scope directly in Rules, with no primary legacy policy tools', async () => {
    renderApp('/policies');
    const nav = screen.getByRole('navigation', { name: 'Main navigation' });
    fireEvent.click(within(nav).getByRole('button', { name: 'Rules' }));
    for (const name of ['Data Types', 'Access Scope']) expect(within(nav).getByRole('link', { name })).toHaveClass('h-8', 'text-sm');
    expect(within(nav).queryByRole('button', { name: 'Policy' })).toBeNull();
    for (const name of ['Policies', 'Score', 'Call History', 'Sensitive Data', 'Findings']) expect(within(nav).queryByRole('link', { name })).not.toBeInTheDocument();
    fireEvent.click(within(nav).getByRole('button', { name: 'APIs' }));
    expect(within(nav).getByRole('link', { name: /^Inventory/ })).toHaveAttribute('href', '/inventory');
    expect(within(nav).getByRole('link', { name: 'Flows' })).toHaveAttribute('href', '/flows');
  });

  it('marks the current page, Inventory on API details too, and its group', async () => {
    const view = renderApp('/inventory');
    let nav = screen.getByRole('navigation', { name: 'Main navigation' });
    const inventory = await within(nav).findByRole('link', { name: /Inventory/ });
    expect(inventory).toHaveAttribute('aria-current', 'page');
    expect(inventory).toHaveClass('bg-nav-on', 'text-primary');
    expect(within(nav).getByRole('button', { name: 'APIs' }).querySelector(':scope > span[aria-hidden]')).toHaveClass('text-foreground');
    expect(within(nav).getByRole('button', { name: 'Connect' }).querySelector(':scope > span[aria-hidden]')).not.toHaveClass('text-foreground');
    view.unmount();

    const detail = renderApp(`/apis/${API_DETAILS[0]!.api_ref}`);
    nav = screen.getByRole('navigation', { name: 'Main navigation' });
    expect(within(nav).getByRole('link', { name: /Inventory/ })).toHaveClass('bg-nav-on', 'text-primary');
    expect(within(nav).getByRole('button', { name: 'APIs' })).toHaveAttribute('aria-expanded', 'true');
    expect(within(nav).getByRole('button', { name: 'APIs' })).toHaveClass('text-primary');
    detail.unmount();

    renderApp('/scoperules');
    const rules = screen.getByRole('button', { name: 'Rules' });
    expect(rules).toHaveClass('text-primary');
    expect(rules).toHaveAttribute('aria-expanded', 'true');
    expect(rules.querySelector(':scope > span[aria-hidden]')).toHaveClass('text-foreground');
  });
});
