import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { http, HttpResponse } from 'msw/http';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { pace, type LogStatus } from '../../logs/api';
import { renderApp } from '../../test/render';
import { server } from '../../test/setup';

const NOT_SHOWN = /\bundefined\b|\bnull\b|NaN/;

// The flows wait for Vector between polls; here the fake API answers at once.
beforeEach(() => {
  pace.scale = 0;
});
afterEach(() => {
  pace.scale = 1;
});

// Node's File: fetch can send it as a body, which jsdom's File cannot. Imported by a variable name so the
// app's type check (browser types only) does not look for Node's.
const NODE_BUFFER = 'node:buffer';
const csv = async (name: string, text: string): Promise<File> => {
  const { File: NodeFile } = (await import(/* @vite-ignore */ NODE_BUFFER)) as { File: typeof File };
  return new NodeFile([text], name, { type: 'text/csv' });
};
const ORDERS = () =>
  csv(
  'orders.csv',
  'time,service,method,path,status,client_ip\n2026-11-08T01:00:00Z,order,GET,/orders/1,200,10.0.0.1\n2026-11-08T01:00:01Z,order,POST,/orders,201,10.0.0.2\n',
);
// Korean column names and an nginx request line, saved by Korean Excel would be CP949; UTF-8 here.
const GATEWAY = () => csv('gateway.csv', '시각,서비스명,request,상태코드\n2026-11-08 10:00:00,gw,GET /cart HTTP/1.1,200\n');

// Requests so far as URLs; the log API calls fetch with paths relative to the page.
function recordRequests(): () => URL[] {
  const spy = vi.spyOn(globalThis, 'fetch');
  return () => spy.mock.calls.map(([input]) => new URL(input instanceof Request ? input.url : String(input), window.location.href));
}
// JSON bodies sent to one path.
function recordBodies(): (path: string) => Record<string, unknown>[] {
  const spy = vi.spyOn(globalThis, 'fetch');
  return path =>
    spy.mock.calls
      .filter(([input]) => new URL(input instanceof Request ? input.url : String(input), window.location.href).pathname === path)
      .map(([, init]) => JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
}
const fileInput = (container: HTMLElement) =>
  waitFor(() => {
    const el = container.querySelector<HTMLInputElement>('input[type="file"]');
    expect(el).not.toBeNull();
    return el!;
  });


describe('Log Sources', () => {
  it('opens on the ways to add a source while nothing is connected', async () => {
    const { container } = renderApp('/logs');
    const add = await screen.findByRole('tab', { name: /Add a source/ });
    expect(add).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByRole('tab', { name: /Connected sources/ })).toBeDisabled();
    const rows = [...container.querySelectorAll('tr[data-add]')].map(tr => tr.getAttribute('data-add'));
    expect(rows).toEqual(['csv', 'syslog', 'kafka']);
    expect(within(container.querySelector<HTMLElement>('tr[data-add="kafka"]')!).getByRole('link', { name: 'Connect now' })).toHaveAttribute('href', '/kafka');
    expect(container.textContent).not.toMatch(NOT_SHOWN);
  });

  it('shows Korean text', async () => {
    renderApp('/logs', { lang: 'ko' });
    expect(await screen.findByRole('tab', { name: /소스 추가/ })).toBeInTheDocument();
    expect(document.body.textContent).toContain('접근 로그 파일을 일괄 수집합니다');
  });
});

describe('CSV upload', { timeout: 20_000 }, () => {
  it('honors the configured server limit when selecting a file', async () => {
    server.use(http.get('/api/logs/upload-limit', () => HttpResponse.json({ max_bytes: 1024 * 1024 })));
    const { container } = renderApp('/csv');
    expect(await screen.findByText(/1 MiB each/)).toBeInTheDocument();
    const big = await csv('oversized.csv', 'x'.repeat(1024 * 1024 + 1));
    fireEvent.change(await fileInput(container), { target: { files: [big] } });
    expect(await screen.findByText(/oversized.csv exceeds the 1 MiB upload limit/)).toBeInTheDocument();
  });

  it('maps two header shapes, sends each file, checks the stored rows and applies', async () => {
    const requests = recordRequests();
    const { container } = renderApp('/csv');
    const input = await fileInput(container);
    fireEvent.change(input, { target: { files: [await ORDERS(), await GATEWAY()] } });

    // one tab per header shape; suggestions from English and Korean names and the request line
    const tabs = await screen.findAllByRole('tab');
    expect(tabs.map(t => t.textContent)).toEqual([expect.stringContaining('orders.csv'), expect.stringContaining('gateway.csv')]);
    expect(screen.getByRole('combobox', { name: 'CSV column for url.path' })).toHaveValue('col:path');
    fireEvent.click(tabs[1]!);
    expect(screen.getByRole('combobox', { name: 'CSV column for service.name' })).toHaveValue('col:서비스명');
    expect(screen.getByRole('combobox', { name: 'CSV column for url.path' })).toHaveValue('request_line');
    expect(screen.getByRole('combobox', { name: 'Request line column for url.path' })).toHaveValue('request');
    expect(container.textContent).toContain('/cart');

    // only optional flow fields are missing: sending goes ahead with no window in between
    fireEvent.click(screen.getByRole('button', { name: 'Save and continue' }));
    const stored = await waitFor(() => {
      const el = container.querySelector('[data-stored]');
      if (!el) throw new Error('not stored yet');
      return el;
    });
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(stored.textContent).toBe('3 rows stored');
    // nothing dropped as too old or empty: those notes stay off
    expect(container.textContent).not.toMatch(/older than the log retention|no value in any mapped column/);
    const urls = requests();
    expect(urls.filter(u => u.pathname === '/api/logs/mapping').length).toBeGreaterThanOrEqual(2);
    expect(urls.filter(u => u.pathname === '/api/logs/csv').map(u => u.searchParams.get('name'))).toEqual(['orders.csv', 'gateway.csv']);

    const start = screen.getByRole('button', { name: 'Start analysis' });
    await waitFor(() => expect(start).toBeEnabled());
    fireEvent.click(start);
    expect(await screen.findByRole('link', { name: 'Open Inventory' })).toBeInTheDocument();
    expect(container.textContent).toContain('/orders/{id}');
    expect(container.textContent).not.toMatch(NOT_SHOWN);
  });

  it('names each mapping row by its schema field, with what it is for under it', async () => {
    const { container } = renderApp('/csv', { lang: 'ko' });
    fireEvent.change(await fileInput(container), { target: { files: [await ORDERS()] } });
    await waitFor(() => expect(container.querySelector('tr[data-field="client.ip"]')).not.toBeNull());
    const row = container.querySelector<HTMLTableRowElement>('tr[data-field="client.ip"]')!;
    expect(row.cells[0]).toHaveTextContent('client.ip');
    expect(row.cells[0]).toHaveTextContent('요청 보낸 쪽 IP');
    expect(container.querySelector('tr[data-field="network.direction"]')!.querySelector('td')).toHaveTextContent('network.direction');
  });

  it('says so when every row was sent before', async () => {
    const { container } = renderApp('/csv');
    for (let round = 0; round < 2; round++) {
      if (round) fireEvent.click(screen.getByRole('button', { name: 'Back to columns' }));
      if (round) fireEvent.click(screen.getByRole('button', { name: 'Change files' }));
      const input = await fileInput(container);
      fireEvent.change(input, { target: { files: [await ORDERS()] } });
      fireEvent.click(await screen.findByRole('button', { name: 'Save and continue' }));
      await waitFor(() => expect(screen.getByRole('button', { name: 'Start analysis' })).toBeEnabled());
    }
    expect(screen.getByText('All rows of these files were stored before, so nothing new was stored.')).toBeInTheDocument();
    expect(container.querySelector('[data-stored]')!.textContent).toBe('0 rows stored2 rows were already stored');
  });

  it('does not apply an upload whose stored rows have no service, method or path (issue #48)', async () => {
    server.use(
      http.get('/api/logs/preview', () =>
        HttpResponse.json({
          rows: 2,
          sample: [{ '@timestamp': '2026-11-08T01:00:00.000Z' }],
          filled: { 'service.name': 0, 'http.request.method': 0, 'url.path': 0 },
        }),
      ),
    );
    const { container } = renderApp('/csv');
    fireEvent.change(await fileInput(container), { target: { files: [await ORDERS()] } });
    fireEvent.click(await screen.findByRole('button', { name: 'Save and continue' }));
    expect(
      await screen.findByText('No stored row has service.name, http.request.method, url.path, so no API can be found. Check the mapping and send again.'),
    ).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Start analysis' })).toBeDisabled();
  });

  it('asks before copying a choice to other files with the same column, and has no Suggest again', async () => {
    const { container } = renderApp('/csv');
    const input = await fileInput(container);
    const gw = await csv('gw.csv', 'ts,app,peer,uri\n2026-11-08T01:00:00Z,gw,order:8080,/orders/1\n');
    const svc = await csv('svc.csv', 'time,service,peer,method,path\n2026-11-08T01:00:00Z,order,10.0.0.9,GET,/orders/1\n');
    fireEvent.change(input, { target: { files: [gw, svc] } });
    const tabs = await screen.findAllByRole('tab');
    expect(screen.queryByRole('button', { name: 'Suggest again' })).toBeNull();

    // gw.csv: peer is the upstream. Not copied to svc.csv, where peer is the caller.
    fireEvent.change(screen.getByRole('combobox', { name: 'CSV column for destination.address' }), { target: { value: 'col:peer' } });
    let ask = await screen.findByRole('dialog', { name: 'Use the same mapping in other files?' });
    expect(within(ask).getByText('svc.csv')).toBeInTheDocument();
    fireEvent.click(within(ask).getByRole('button', { name: 'Only this file' }));
    fireEvent.click(tabs[1]!);
    expect(screen.getByRole('combobox', { name: 'CSV column for destination.address' })).toHaveValue('');

    // svc.csv: peer is the client IP, and gw.csv may use it the same way when the person says so.
    fireEvent.change(screen.getByRole('combobox', { name: 'CSV column for client.ip' }), { target: { value: 'col:peer' } });
    ask = await screen.findByRole('dialog', { name: 'Use the same mapping in other files?' });
    expect(within(ask).getByText('gw.csv')).toBeInTheDocument();
    fireEvent.click(within(ask).getByRole('button', { name: 'Apply to these files too' }));
    fireEvent.click(tabs[0]!);
    expect(screen.getByRole('combobox', { name: 'CSV column for client.ip' })).toHaveValue('col:peer');
    expect(screen.getByRole('combobox', { name: 'CSV column for destination.address' })).toHaveValue('col:peer');
  });

  it('turns down more than five files', async () => {
    const { container } = renderApp('/csv');
    const input = await fileInput(container);
    const files = await Promise.all(Array.from({ length: 6 }, (_, i) => csv(`f${i}.csv`, 'a,b\n1,2')));
    fireEvent.change(input, { target: { files } });
    expect(await screen.findByText('Choose up to 5 files at once.')).toBeInTheDocument();
  });

});

// A Caddy access log (one JSON object per line), with a line that is no log line. Made-up values.
const caddyLine = (n: number, method: string, uri: string, ip: string) =>
  JSON.stringify({
    level: 'info', ts: 1735725600 + n, logger: 'http.log.access.log0', msg: 'handled request',
    request: { remote_ip: '10.0.0.5', remote_port: '41342', client_ip: ip, proto: 'HTTP/2.0', method, host: 'example.com', uri,
               headers: { 'User-Agent': ['curl/8.0'], Cookie: ['REDACTED'] } },
    bytes_read: 0, user_id: '', duration: 0.001, size: 10, status: 200, resp_headers: { Server: ['Caddy'] },
  });
const CADDY = () =>
  csv('caddy-access.jsonl', [caddyLine(1, 'GET', '/search?q=x', '203.0.113.45'), caddyLine(2, 'POST', '/api/orders', '10.0.0.7'), 'Caddy started'].join('\n') + '\n');

describe('Log line upload', { timeout: 20_000 }, () => {
  it('reads a Caddy log as a gateway in front of the service typed on the screen', async () => {
    const bodies = recordBodies();
    const { container } = renderApp('/csv');
    fireEvent.change(await fileInput(container), { target: { files: [await CADDY()] } });

    const gateway = await screen.findByRole('radio', { name: 'Gateway log' });
    expect(gateway).toBeChecked();
    // no gateway name is made up: it is typed
    expect(screen.getByRole('textbox', { name: 'Service name for every line' })).toHaveValue('');
    expect(screen.getByRole('combobox', { name: 'Key for client.ip' })).toHaveValue('request.client_ip');

    // the gateway name and the service behind the gateway are needed: the APIs belong to that service
    fireEvent.click(screen.getByRole('button', { name: 'Save and continue' }));
    expect(await screen.findByText('Pick a key or type a value for the highlighted fields.')).toBeInTheDocument();
    const upstream = screen.getByRole('textbox', { name: 'Service behind the gateway' });
    expect(upstream).toHaveAttribute('aria-invalid', 'true');
    fireEvent.change(screen.getByRole('textbox', { name: 'Service name for every line' }), { target: { value: 'caddy' } });
    fireEvent.change(upstream, { target: { value: 'shop-web' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save and continue' }));

    await waitFor(() => expect(container.querySelector('[data-stored]')).not.toBeNull());
    const saved = bodies('/api/logs/lines/mapping').find(b => b.mapping)!.mapping as Record<string, { kind: string; keys?: string[]; value?: string }>;
    expect(saved['service.name']).toEqual({ kind: 'fixed', value: 'caddy' });
    expect(saved['service.type']).toEqual({ kind: 'fixed', value: 'gateway' });
    expect(saved['destination.address']).toEqual({ kind: 'fixed', value: 'shop-web' });
    // the gateway attests access in the environment shown (prod unless changed)
    expect(saved['sade.lines_gateway']).toEqual({ environment: 'prod' });
    expect(saved['network.forwarded_ip']!.keys).toContain('request.headers.X-Forwarded-For');
  });

  it('suggests Caddy keys, asks for the service name, saves both and sends the file', async () => {
    const bodies = recordBodies();
    const requests = recordRequests();
    const { container } = renderApp('/csv');
    fireEvent.change(await fileInput(container), { target: { files: [await CADDY()] } });

    expect(await screen.findByRole('combobox', { name: 'Key for url.path' })).toHaveValue('request.uri');
    expect(screen.getByRole('combobox', { name: 'Key for http.request.method' })).toHaveValue('request.method');
    expect(screen.getByRole('combobox', { name: 'Key for client.ip' })).toHaveValue('request.client_ip');
    expect(screen.getByRole('combobox', { name: 'Key for host.name' })).toHaveValue('request.host');
    expect(screen.getByRole('combobox', { name: 'Key for service.name' })).toHaveValue('fixed');
    expect(container.textContent).toContain('Read 3 lines from the start of the files: 2 parsed, 1 not read');
    expect(container.textContent).toContain('/search?q=x');

    // not a gateway's log here: the service itself is named on the screen
    fireEvent.click(screen.getByRole('radio', { name: 'App log' }));
    fireEvent.change(screen.getByRole('textbox', { name: 'Service name for every line' }), { target: { value: '' } });
    // no service name yet: the field is marked and nothing is sent
    fireEvent.click(screen.getByRole('button', { name: 'Save and continue' }));
    expect(await screen.findByText('Pick a key or type a value for the highlighted fields.')).toBeInTheDocument();
    expect(container.querySelector('tr[data-field="service.name"]')).toHaveClass('bg-primary-soft');
    fireEvent.change(screen.getByRole('textbox', { name: 'Service name for every line' }), { target: { value: 'shop-web' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save and continue' }));

    const stored = await waitFor(() => {
      const el = container.querySelector('[data-stored]');
      if (!el) throw new Error('not stored yet');
      return el;
    });
    expect(stored.textContent).toBe('2 rows stored');
    expect(container.textContent).toContain('1 lines are neither JSON nor an nginx or Apache access log, so they are not stored.');
    const saved = bodies('/api/logs/lines/mapping').find(b => b.mapping)!.mapping as Record<string, { kind: string; keys?: string[]; value?: string }>;
    expect(saved['service.name']).toEqual({ kind: 'fixed', value: 'shop-web' });
    expect(saved['service.type']).toBeUndefined();
    expect(saved['url.path']!.keys![0]).toBe('request.uri');
    expect(saved['url.path']!.keys).toContain('url.path');
    expect(requests().filter(u => u.pathname === '/api/logs/lines').map(u => u.searchParams.get('name'))).toEqual(['caddy-access.jsonl']);
    expect(requests().some(u => u.pathname === '/api/logs/csv')).toBe(false);
    expect(screen.getByRole('button', { name: 'Back to keys' })).toBeInTheDocument();
    expect(container.textContent).not.toMatch(NOT_SHOWN);
  });

  it('asks for CSV files and log line files to be uploaded apart', async () => {
    const { container } = renderApp('/csv');
    fireEvent.change(await fileInput(container), { target: { files: [await CADDY(), await ORDERS()] } });
    expect(await screen.findByText('Upload CSV files and log line files separately.')).toBeInTheDocument();
  });

  it('shows the key screen in Korean', async () => {
    const { container } = renderApp('/csv', { lang: 'ko' });
    fireEvent.change(await fileInput(container), { target: { files: [await CADDY()] } });
    expect(await screen.findByRole('textbox', { name: '모든 줄의 서비스 이름' })).toBeInTheDocument();
    expect(container.textContent).toContain('파일 앞부분 3줄 읽음');
    expect(container.textContent).toContain('키 지정');
  });
});

describe('Kafka', { timeout: 20_000 }, () => {
  it('checks the brokers, lists topics, receives samples, maps one key per field and stores', async () => {
    const requests = recordRequests();
    const { container } = renderApp('/kafka');
    fireEvent.change(await screen.findByLabelText('Bootstrap servers'), { target: { value: 'kafka:9092' } });
    fireEvent.click(screen.getByRole('button', { name: 'Check connection' }));
    fireEvent.click(await screen.findByRole('checkbox', { name: 'app-logs' }));
    // ticking a topic checks the connection again; Connect waits for that answer
    const connect = await screen.findByRole('button', { name: 'Connect and receive samples' });
    await waitFor(() => expect(connect).toBeEnabled());
    fireEvent.click(connect);
    await waitFor(() => expect(screen.getByRole('button', { name: /^Map fields \(2 messages\)$/ })).toBeEnabled());
    // the message no parser reads is counted apart and the coverage names its denominator
    expect(screen.getByText('Received 3, parsed 2, not parsed 1')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /^Map fields/ }));
    expect(screen.getByText('Received 3, parsed 2, not parsed 1')).toBeInTheDocument();

    expect(screen.getByRole('combobox', { name: 'Message key for service.name' })).toHaveValue('service');
    expect(screen.getByRole('combobox', { name: 'Message key for url.path' })).toHaveValue('path');
    expect(screen.queryByText('Keys')).toBeNull();

    // A required field left empty stops the save in place, and nothing is sent.
    const serviceKey = screen.getByRole('combobox', { name: 'Message key for service.name' });
    fireEvent.change(serviceKey, { target: { value: '' } });
    fireEvent.click(screen.getByRole('button', { name: 'Apply and start storing' }));
    expect(await screen.findByText('Pick a key for the highlighted fields.')).toBeInTheDocument();
    expect(requests().some(u => u.pathname === '/api/logs/stream/kafka/mapping')).toBe(false);
    fireEvent.change(serviceKey, { target: { value: 'service' } });

    // Optional fields left empty do not ask again: the mapping is saved and the Done step shows the stored rows.
    fireEvent.click(screen.getByRole('button', { name: 'Apply and start storing' }));
    const stored = await waitFor(() => {
      const el = container.querySelector('[data-stored]');
      if (!el) throw new Error('not stored yet');
      return el;
    });
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(stored.textContent).toBe('2 rows stored');
    await waitFor(() => expect(screen.getByRole('button', { name: 'Start analysis' })).toBeEnabled());
    expect(screen.getByRole('button', { name: 'Check stored rows' })).toBeInTheDocument();
    const put = requests().find(u => u.pathname === '/api/logs/stream/kafka/mapping');
    expect(put).toBeDefined();
    expect(requests().filter(u => u.pathname === '/api/logs/stream/kafka/test').length).toBeGreaterThanOrEqual(2);
    expect(container.textContent).not.toMatch(NOT_SHOWN);
  });
});

describe('Kafka security', { timeout: 20_000 }, () => {
  it('sends the SASL password with the check and the connection, and keeps no value afterwards', async () => {
    const bodies = recordBodies();
    const { container } = renderApp('/kafka');
    fireEvent.change(await screen.findByLabelText('Bootstrap servers'), { target: { value: 'kafka:9094' } });
    expect(screen.queryByText(/Plaintext brokers only/)).toBeNull();
    fireEvent.change(screen.getByLabelText('Security protocol'), { target: { value: 'SASL_SSL' } });
    fireEvent.change(screen.getByLabelText('SASL mechanism'), { target: { value: 'SCRAM-SHA-256' } });
    fireEvent.change(screen.getByLabelText('SASL user name'), { target: { value: 'sade' } });
    fireEvent.change(screen.getByLabelText('SASL password'), { target: { value: 's3cret' } });
    expect(screen.getByText('System CAs are used')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Check connection' }));
    fireEvent.click(await screen.findByRole('checkbox', { name: 'app-logs' }));
    const connect = await screen.findByRole('button', { name: 'Connect and receive samples' });
    await waitFor(() => expect(connect).toBeEnabled());
    fireEvent.click(connect);
    await waitFor(() => expect(screen.getByRole('button', { name: /^Map fields/ })).toBeInTheDocument());

    const test = bodies('/api/logs/stream/kafka/test')[0]!;
    expect(test).toMatchObject({ security_protocol: 'SASL_SSL', sasl_mechanism: 'SCRAM-SHA-256', sasl_username: 'sade', sasl_password: 's3cret', clear_secrets: [] });
    expect(test).not.toHaveProperty('secrets');
    expect(bodies('/api/logs/stream/kafka/connection')[0]).toMatchObject({ sasl_password: 's3cret' });
    expect(container.textContent).not.toContain('s3cret');

    // Back on Connect, the saved password shows as set and is not sent again unless typed.
    fireEvent.click(screen.getByRole('button', { name: 'Change connection' }));
    expect(await screen.findByLabelText('SASL password')).toHaveValue('');
    expect(screen.getByLabelText('SASL password')).toHaveAttribute('placeholder', 'Saved');
  });
});

describe('Collection status', { timeout: 20_000 }, () => {
  it('says Check needed when a live Kafka source stopped storing', async () => {
    const status: LogStatus = {
      vector: true,
      clickhouse: { rows: 10, last_ingested_at: '2026-11-09T00:00:00Z', sources: { kafka: { rows: 10, last_ingested_at: '2026-11-09T00:00:00Z' } } },
      mapping_updated_at: null,
      analysis: null,
      streams: {
        kafka: {
          state: 'live', updated_at: '2026-11-08T00:00:00Z', last_sample_at: null,
          health: { status: 'check', reason: 'kafka_stuck', lag: 42, quiet_minutes: 10, error: null },
        },
      },
    };
    server.use(http.get('/api/logs/status', () => HttpResponse.json(status)));
    renderApp('/logs');
    expect(await screen.findByText('Check needed')).toBeInTheDocument();
    expect(screen.queryByText('Collecting')).toBeNull();
    expect(screen.getByText('42 messages are waiting, but nothing was stored for 10 minutes.')).toBeInTheDocument();
    expect(screen.getByText('42 messages waiting')).toBeInTheDocument();
  });
});

describe('Syslog', { timeout: 20_000 }, () => {
  it('shows the address and certificate, then receives samples and disconnects', async () => {
    const { container } = renderApp('/syslog');
    expect(await screen.findByRole('link', { name: 'Download certificate' })).toHaveAttribute('href', '/api/logs/stream/syslog/certificate');
    expect(container.textContent).toContain('localhost:6514');
    fireEvent.click(screen.getByRole('button', { name: 'Start receiving samples' }));
    await waitFor(() => expect(screen.getByRole('button', { name: /^Map fields \(2 messages\)$/ })).toBeEnabled());
    fireEvent.click(screen.getByRole('button', { name: 'Disconnect' }));
    fireEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Disconnect' }));
    expect(await screen.findByRole('button', { name: 'Start receiving samples' })).toBeInTheDocument();
    expect(container.textContent).not.toMatch(NOT_SHOWN);
  });
});

it('derives CSV access provenance from the mapped client IP column, with no questions', async () => {
  const requests = recordRequests();
  const { container } = renderApp('/csv');
  expect(await screen.findByText('Upload the access logs of the production environment.')).toBeInTheDocument();
  fireEvent.change(await fileInput(container), { target: { files: [await ORDERS()] } });
  fireEvent.change(await screen.findByRole('combobox', { name: 'CSV column for client.ip' }), { target: { value: 'col:client_ip' } });
  expect(screen.queryByRole('combobox', { name: 'orders.csv Log role' })).toBeNull();
  expect(container.textContent).not.toContain('Access log evidence');
  fireEvent.click(screen.getByRole('button', { name: 'Save and continue' }));
  await waitFor(() => expect(requests().some(url => url.pathname === '/api/logs/csv')).toBe(true));
  const query = requests().find(url => url.pathname === '/api/logs/csv')!.searchParams;
  expect(query.get('access_environment')).toBe('prod');
  expect(query.get('access_role')).toBe('app');
  expect(query.get('access_source_ip_column')).toBe('client_ip');
  // No destination.address mapped: an app log, so no gateway target.
  expect(query.get('access_target_service')).toBeNull();
});
