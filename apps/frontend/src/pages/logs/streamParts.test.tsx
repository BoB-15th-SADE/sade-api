// Kafka and syslog additions of 11-09: dropped-message counts, plaintext syslog, time zones, service name per topic.
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { pace } from '../../logs/api';
import { streamMappingOf } from '../../logs/model';
import { renderApp } from '../../test/render';
import { syslogBody, syslogFormFrom } from './streamParts';

beforeEach(() => {
  pace.scale = 0;
});
afterEach(() => {
  pace.scale = 1;
});

function recordBodies(): (path: string) => Record<string, unknown>[] {
  const spy = vi.spyOn(globalThis, 'fetch');
  return path =>
    spy.mock.calls
      .filter(([input]) => new URL(input instanceof Request ? input.url : String(input), window.location.href).pathname === path)
      .map(([, init]) => JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
}

describe('stream helpers', () => {
  it('saves a service name per topic in the service.name rule, keeping the keys', () => {
    expect(streamMappingOf({ 'service.name': ['svc'], 'url.path': ['path'] }, { 'orders-log': ' order ', web: '' })).toEqual({
      'service.name': { kind: 'alias', keys: ['svc'], topics: { 'orders-log': 'order' } },
      'url.path': { kind: 'alias', keys: ['path'] },
    });
    // a name per topic alone is enough for service.name
    expect(streamMappingOf({}, { a: 'x' })).toEqual({ 'service.name': { kind: 'alias', keys: [], topics: { a: 'x' } } });
    expect(streamMappingOf({ 'url.path': ['p'] })).toEqual({ 'url.path': { kind: 'alias', keys: ['p'] } });
  });

  it('sends plaintext syslog only when TCP or UDP is on', () => {
    expect(syslogBody({ timezone: '', tcp: false, udp: false, allow: '10.0.0.0/8' })).toEqual({ timezone: '', plain: null });
    expect(syslogBody({ timezone: 'UTC', tcp: false, udp: true, allow: '10.0.0.0/8' })).toEqual({
      timezone: 'UTC', plain: { tcp: false, udp: true, allow: '10.0.0.0/8' },
    });
    expect(syslogFormFrom({ timezone: 'Asia/Tokyo', plain: { tcp: true, udp: false, allow: ['10.0.0.0/8', '192.168.1.5/32'] } })).toEqual({
      timezone: 'Asia/Tokyo', tcp: true, udp: false, allow: '10.0.0.0/8, 192.168.1.5/32',
    });
  });
});

describe('Syslog plaintext', { timeout: 20_000 }, () => {
  it('asks for an allow list, warns, and sends it with the time zone', async () => {
    const bodies = recordBodies();
    renderApp('/syslog');
    fireEvent.click(await screen.findByRole('checkbox', { name: 'TCP' }));
    expect(screen.getByText(/anyone who can reach this port can send logs/)).toBeInTheDocument();
    // published on 127.0.0.1 only: say how to open it
    expect(screen.getByText(/SADE_SYSLOG_PLAIN_BIND=0\.0\.0\.0/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Senders allowed'), { target: { value: '10.0.0.0/8' } });
    fireEvent.change(screen.getByLabelText('Log time zone'), { target: { value: 'UTC' } });
    fireEvent.click(screen.getByRole('button', { name: 'Start receiving samples' }));
    await waitFor(() => expect(bodies('/api/logs/stream/syslog/connection')).toHaveLength(1));
    expect(bodies('/api/logs/stream/syslog/connection')[0]).toEqual({ timezone: 'UTC', plain: { tcp: true, udp: false, allow: '10.0.0.0/8' } });
    // Wait for the answer to be shown: the test must not end while the page still waits for it.
    expect(await screen.findByRole('button', { name: /^Map fields/ })).toBeInTheDocument();
  });
});

describe('Kafka', { timeout: 30_000 }, () => {
  it('names a topic service, then shows received, stored and dropped messages', async () => {
    const bodies = recordBodies();
    const view = renderApp('/kafka');
    fireEvent.change(await screen.findByLabelText('Bootstrap servers'), { target: { value: 'kafka:9092' } });
    fireEvent.click(screen.getByRole('button', { name: 'Check connection' }));
    fireEvent.click(await screen.findByRole('checkbox', { name: 'app-logs' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Connect and receive samples' }));
    await waitFor(() => expect(screen.getByRole('button', { name: /^Map fields \(2 messages\)$/ })).toBeEnabled());
    fireEvent.click(screen.getByRole('button', { name: /^Map fields/ }));
    fireEvent.change(await screen.findByLabelText('Service name for topic app-logs'), { target: { value: 'order' } });
    fireEvent.click(screen.getByRole('button', { name: 'Apply and start storing' }));
    await waitFor(() => expect(bodies('/api/logs/stream/kafka/mapping')).toHaveLength(1));
    const mapping = bodies('/api/logs/stream/kafka/mapping')[0]!.mapping as Record<string, { topics?: Record<string, string> }>;
    expect(mapping['service.name']!.topics).toEqual({ 'app-logs': 'order' });

    // the status view of the live source
    // the Done step's own link; the page head has a back link to the same place
    const done = (await screen.findAllByRole('link', { name: 'Back to Log Sources' })).at(-1)!;
    fireEvent.click(done);
    // Log Sources keeps the table short: the counts are on the source's own page
    expect(await screen.findByRole('heading', { name: 'Log Sources' })).toBeInTheDocument();
    expect(screen.queryByText('Received 12, stored 9, dropped 3')).not.toBeInTheDocument();
    // the live source's own page, opened anew
    view.unmount();
    renderApp('/kafka');
    expect(await screen.findByText('Messages since Vector loaded the mapping')).toBeInTheDocument();
    const reasons = screen.getByRole('columnheader', { name: 'Why it was not stored' }).closest('table')!;
    expect(within(reasons).getByText('Format not readable')).toBeInTheDocument();
    expect(within(reasons).getByText('Not an HTTP request')).toBeInTheDocument();
    expect(within(reasons).queryByText('Older than the retention')).toBeNull(); // 0 is left out
    expect(screen.getByText('kernel: eth0 link up')).toBeInTheDocument();
    expect(screen.getByText(/app-logs → order/)).toBeInTheDocument();
  });

});
