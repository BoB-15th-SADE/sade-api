import { fireEvent, render, screen, within } from '@testing-library/react';
import { expect, it } from 'vitest';
import { LangProvider } from '../../i18n/i18n';
import { recordRequests } from '../../test/render';
import { PassiveCheckPanel } from './PassiveCheckPanel';

it('keeps checks selected across categories and evaluates only those checks in the browser', () => {
  const requests = recordRequests();
  render(<LangProvider initial="en"><PassiveCheckPanel /></LangProvider>);

  const run = screen.getByRole('button', { name: 'Run test' });
  expect(run).toBeDisabled();
  fireEvent.click(screen.getByRole('checkbox', { name: 'Allowed-origin policy' }));
  fireEvent.click(screen.getByRole('button', { name: /^HTTP headers/ }));
  fireEvent.click(screen.getByRole('checkbox', { name: 'HTTP Strict Transport Security' }));
  fireEvent.click(screen.getByRole('checkbox', { name: 'Content-Type declaration' }));
  expect(screen.getByText('3 selected')).toBeVisible();

  fireEvent.click(screen.getByRole('button', { name: 'Load sample' }));
  fireEvent.click(run);
  const results = within(screen.getByRole('region', { name: 'Response analysis results' }));
  expect(results.getAllByRole('listitem')).toHaveLength(3);
  expect(results.getByText('These findings are from the sample response.')).toBeVisible();
  expect(results.getByText(/wildcard origin was observed/i)).toBeVisible();
  expect(results.getByText(/positive HSTS max-age was not observed/i)).toBeVisible();
  expect(results.getAllByText('Needs review')).toHaveLength(2);
  expect(results.getByText('Meets observed criteria')).toBeVisible();
  expect(results.getByRole('heading', { level: 2 })).toHaveFocus();
  expect(requests()).toEqual([]);

  fireEvent.click(screen.getByRole('button', { name: /^Cross-Origin Resource Sharing/ }));
  expect(screen.getByRole('checkbox', { name: 'Allowed-origin policy' })).toBeChecked();
  expect(screen.getByRole('checkbox', { name: 'Credential sharing' })).not.toBeChecked();
  fireEvent.click(screen.getByRole('button', { name: 'Clear selection' }));
  expect(run).toBeDisabled();
  expect(screen.queryByRole('region', { name: 'Response analysis results' })).not.toBeInTheDocument();
});

it('preselects a linked category and focuses invalid pasted data before evaluating it', () => {
  render(<LangProvider initial="en"><PassiveCheckPanel initialCategory="version-disclosure" /></LangProvider>);
  expect(screen.getByRole('checkbox', { name: 'Version information disclosure' })).toBeChecked();
  const status = screen.getByLabelText('HTTP status code');
  const headers = screen.getByLabelText('Response headers');
  const run = screen.getByRole('button', { name: 'Run test' });

  fireEvent.click(run);
  expect(status).toHaveFocus();
  expect(screen.getByRole('alert')).toHaveTextContent(/100 to 599/);
  fireEvent.change(status, { target: { value: '200' } });
  fireEvent.change(headers, { target: { value: 'bad header line' } });
  fireEvent.click(run);
  expect(headers).toHaveFocus();
  expect(screen.getByRole('alert')).toHaveTextContent(/response header/);

  fireEvent.change(headers, { target: { value: 'Server: Sample/2.0\nSet-Cookie: demo=synthetic' } });
  fireEvent.click(run);
  const results = within(screen.getByRole('region', { name: 'Response analysis results' }));
  expect(results.getByText('Needs review')).toBeVisible();
  expect(results.getByText(/version-like value/i)).toBeVisible();
  expect(results.queryByText(/Sample\/2.0|synthetic/)).not.toBeInTheDocument();
});
