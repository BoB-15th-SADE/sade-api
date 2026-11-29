import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { expect, it } from 'vitest';
import { renderApp } from '../test/render';
import { server } from '../test/setup';
// Load lazy rule editors before timing navigation behavior.
import '../pages/policy/SettingsPage';
import '../pages/management/DataTypesPage';
import '../pages/policy/AccessScopePage';

it('keeps core asset navigation and primary Rules, with dark mode where Settings was', async () => {
  renderApp('/settings');
  await screen.findByRole('heading', { name: 'Service names', level: 1 });
  const nav = within(screen.getByRole('navigation', { name: 'Main navigation' }));
  expect(nav.getByRole('link', { name: 'Overview' })).toBeInTheDocument();
  fireEvent.click(nav.getByRole('button', { name: 'SADE AI' }));
  expect(nav.getByRole('link', { name: 'Assessment' })).toHaveAttribute('href', '/assessments');
  expect(nav.getByRole('link', { name: 'Configuration' })).toHaveAttribute('href', '/ai-configuration');
  fireEvent.click(nav.getByRole('button', { name: 'APIs' }));
  for (const name of ['Inventory', 'Flows']) expect(nav.getByRole('link', { name: new RegExp('^' + name) })).toBeInTheDocument();
  expect(nav.getByRole('button', { name: 'Connect' })).toBeInTheDocument();
  for (const name of ['Policy', 'Policies', 'Score']) {
    expect(nav.queryByRole('link', { name })).toBeNull();
    expect(nav.queryByRole('button', { name })).toBeNull();
  }
  expect(screen.queryByRole('link', { name: 'Settings' })).toBeNull();
  expect(screen.getByRole('button', { name: /^(Dark|Light) mode$/ })).toBeInTheDocument();
  expect(await screen.findByDisplayValue('orders')).toBeInTheDocument();
  fireEvent.click(nav.getByRole('button', { name: 'Rules' }));
  expect(nav.getByRole('link', { name: 'Data Types' })).toHaveAttribute('href', '/datatypes');
  expect(nav.getByRole('link', { name: 'Access Scope' })).toHaveAttribute('href', '/scoperules');
  expect(nav.queryByRole('button', { name: 'Policy' })).toBeNull();
});

it.each(['Data Types', 'Access Scope'])('opens the retained %s editor directly from primary Rules', async name => {
  renderApp('/overview');
  const nav = within(screen.getByRole('navigation', { name: 'Main navigation' }));
  fireEvent.click(nav.getByRole('button', { name: 'Rules' }));
  fireEvent.click(nav.getByRole('link', { name }));
  expect(await screen.findByRole('heading', { level: 1, name })).toBeInTheDocument();
});

it('opens the service name rules in a window from Flows', async () => {
  renderApp('/flows');
  fireEvent.click(await screen.findByRole('button', { name: 'Service names' }));
  const dialog = within(await screen.findByRole('dialog', { name: 'Service names' }));
  expect(await dialog.findByDisplayValue('orders')).toBeInTheDocument();
});

it.each(['/policies', '/score', '/findings?severity=high'])('retains %s with a current/latest legacy notice and no implicit writes', async path => {
  const writes: string[] = [];
  server.events.on('request:start', ({ request }) => { if (request.method !== 'GET') writes.push(request.method + ' ' + new URL(request.url).pathname); });
  renderApp(path);
  expect(await screen.findByRole('note')).toHaveTextContent('Optional legacy policy tools use current/latest policy inputs.');
  expect(screen.getByRole('note')).toHaveTextContent('not framework assessments or an API priority score');
  await screen.findByRole('heading', { level: 1, name: path === '/policies' ? 'Policies' : 'Score' });
  await waitFor(() => expect(writes).toEqual([]));
});

it('opens the rule-judged checks without running a model or writing anything', async () => {
  const requests: string[] = [], writes: string[] = [];
  server.events.on('request:start', ({ request }) => { requests.push(new URL(request.url).pathname); if (request.method !== 'GET') writes.push(request.url); });
  renderApp('/assessments');
  expect(await screen.findByRole('heading', { level: 1, name: 'Assessment' })).toBeInTheDocument();
  expect(await screen.findByText('Framework checks')).toBeInTheDocument();
  expect(requests).toContain('/api/v1/framework-checks');
  expect(writes).toEqual([]);
  expect(screen.queryByText('Coming Soon')).toBeNull();
  expect(screen.queryByText('P1')).toBeNull();
});
