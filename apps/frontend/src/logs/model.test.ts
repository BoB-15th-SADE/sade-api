import { describe, expect, it } from 'vitest';
import FIELDS from '../mocks/log-fields.json';
import {
  csvCell,
  csvDelimiter,
  csvKey,
  csvParse,
  csvResolve,
  decodeHead,
  emptyLabel,
  GROUP_PURPOSE,
  groupFiles,
  isLinesFile,
  kafkaBody,
  kafkaFormKey,
  linesMappingOf,
  liveGroup,
  missingFields,
  periodInput,
  optionalNotFound,
  readCsvHead,
  readLine,
  readLinesHead,
  rulesOf,
  shareRule,
  shareTargets,
  streamResolve,
  suggestGroup,
  suggestStream,
  type CsvFile,
  type CsvGroup,
  type KafkaForm,
  type LogField,
  type Mapping,
  type StreamSample,
} from './model';

const fields = FIELDS as LogField[];

function head(name: string, text: string): CsvFile {
  const r = readCsvHead(new File([text], name), text, 'UTF-8');
  if (typeof r === 'string') throw new Error(r);
  return r;
}
const groupOf = (name: string, text: string) => groupFiles([head(name, text)])[0]!;

describe('reading a CSV head', () => {
  it('picks the separator used most outside quotes', () => {
    expect(csvDelimiter('a,b,c')).toBe(',');
    expect(csvDelimiter('a\tb\tc')).toBe('\t');
    expect(csvDelimiter('"x;y",a|b|c')).toBe('|');
    expect(csvDelimiter('single')).toBe(',');
  });

  it('parses quotes, doubled quotes, CRLF and a BOM, and drops the cut last row', () => {
    expect(csvParse('﻿a,b\r\n"x,1","say ""hi"""\r\n')).toEqual([
      ['a', 'b'],
      ['x,1', 'say "hi"'],
    ]);
    expect(csvParse('a;b\n1;2\n3;', true, ';')).toEqual([
      ['a', 'b'],
      ['1', '2'],
    ]);
  });

  it('reads UTF-8, and CP949 when the bytes are not UTF-8', () => {
    expect(decodeHead(new TextEncoder().encode('시각,경로').buffer as ArrayBuffer)).toEqual({ text: '시각,경로', encoding: 'UTF-8' });
    // "시각" in CP949
    const cp949 = new Uint8Array([0xbd, 0xc3, 0xb0, 0xa2]);
    expect(decodeHead(cp949.buffer)).toEqual({ text: '시각', encoding: 'CP949' });
  });

  it('needs a header row and keeps at most 50 sample rows', () => {
    expect(readCsvHead(new File([''], 'empty.csv'), '', 'UTF-8')).toBe('the first line must be a header with column names.');
    const rows = Array.from({ length: 80 }, (_, i) => `2026-11-08,order,GET,/o/${i}`).join('\n');
    const f = head('big.csv', `time\tservice\tmethod\tpath\n${rows.replaceAll(',', '\t')}`);
    expect(f.delimiter).toBe('\t');
    expect(f.columns).toEqual(['time', 'service', 'method', 'path']);
    expect(f.sample).toHaveLength(50);
  });

  it('groups files with the same columns in any order or case', () => {
    expect(csvKey(['Path', 'time'])).toBe(csvKey(['TIME', 'path ']));
    const groups = groupFiles([head('a.csv', 'time,path\n1,/a'), head('b.csv', 'PATH,Time\n/b,2'), head('c.csv', 'ts,uri\n3,/c')]);
    expect(groups.map(g => g.files)).toEqual([['a.csv', 'b.csv'], ['c.csv']]);
    expect(groups[0]!.sample).toHaveLength(2);
  });
});

describe('suggesting a CSV mapping', () => {
  it('maps known English and Korean column names', () => {
    const g = suggestGroup(groupOf('kr.csv', '시각,서비스명,메서드,요청경로,상태코드,클라이언트IP\n2026-11-08 10:00:00,order,GET,/orders/1,200,10.0.0.1'), fields, [], [], true);
    expect(g.mapping['@timestamp']).toEqual({ kind: 'column', column: '시각' });
    expect(g.mapping['service.name']).toEqual({ kind: 'column', column: '서비스명' });
    expect(g.mapping['url.path']).toEqual({ kind: 'column', column: '요청경로' });
    expect(g.mapping['client.ip']).toEqual({ kind: 'column', column: '클라이언트IP' });
    expect(g.mapping['trace.id']).toBeNull();
    expect(g.from).toBe('');
  });

  it('splits a request line into the method and the path', () => {
    const g = suggestGroup(groupOf('alb.csv', 'time,request,elb_status_code\n2026-11-08T01:00:00Z,GET /orders/1?x=1 HTTP/1.1,200'), fields, [], [], true);
    expect(g.mapping['http.request.method']).toEqual({ kind: 'request_line', column: 'request' });
    expect(g.mapping['url.path']).toEqual({ kind: 'request_line', column: 'request' });
    expect(csvResolve(g, 'http.request.method').first).toBe('GET');
    expect(csvResolve(g, 'url.path').first).toBe('/orders/1?x=1');
  });

  it('maps ECS column names with dots and @ to the fields of the same name, and never a size column to a body', () => {
    // issue #48: an Elastic export, and a saved mapping of another file that used a size column for the body
    const g = groupOf(
      'envoy.csv',
      '@timestamp,service.name,url.path,http.request.bytes,http.response.bytes\n2026-11-08T10:00:02.276Z,frontend,/,0,11455',
    );
    const other: Mapping = { 'http.request.body.content': { kind: 'column', column: 'http.request.bytes' } };
    const s = suggestGroup(g, fields, [other], [], true);
    expect(s.mapping['@timestamp']).toEqual({ kind: 'column', column: '@timestamp' });
    expect(s.mapping['service.name']).toEqual({ kind: 'column', column: 'service.name' });
    expect(s.mapping['url.path']).toEqual({ kind: 'column', column: 'url.path' });
    expect(s.mapping['http.request.body.content']).toBeNull();
    expect(s.mapping['http.response.body.content']).toBeNull();
  });

  it('reuses the mapping saved for the same columns, unless asked to suggest again', () => {
    const saved: Mapping = { '@timestamp': { kind: 'column', column: 'when' }, 'service.name': { kind: 'fixed', value: 'shop' } };
    const g = groupOf('x.csv', 'when,where\n1,/a');
    const profile = { profile: 'p', columns: ['when', 'where'], mapping: saved, file_name: 'old.csv', updated_at: '' };
    const kept = suggestGroup(g, fields, [], [profile], true);
    expect(kept.from).toBe('saved');
    expect(kept.mapping['service.name']).toEqual({ kind: 'fixed', value: 'shop' });
    const again = suggestGroup(g, fields, [], [profile], false);
    expect(again.from).toBe('');
    expect(again.mapping['service.name']).toBeNull();
  });

  it('shares a rule another file uses for a column this file also has', () => {
    const other: Mapping = { 'service.name': { kind: 'column', column: 'svc_code' }, 'host.name': { kind: 'fixed', value: 'pc1' } };
    const g = suggestGroup(groupOf('y.csv', 'SVC_CODE,ts\norder,1'), fields, [other], [], true);
    expect(g.mapping['service.name']).toEqual({ kind: 'column', column: 'SVC_CODE' });
    // fixed values belong to their own file
    expect(g.mapping['host.name']).toBeNull();
    expect(g.from).toBe('shared');
  });

  it('copies a hand-made choice to the other files that have the column, but not over their own choices', () => {
    const a = { ...groupOf('a.csv', 'svc,x\n1,2'), mapping: { 'service.name': { kind: 'column', column: 'svc' } } } as CsvGroup;
    const b = groupOf('b.csv', 'SVC,y\n1,2');
    const c = { ...groupOf('c.csv', 'svc,z\n1,2'), touched: new Set(['service.name']), mapping: { 'service.name': { kind: 'column', column: 'z' } } } as CsvGroup;
    const d = groupOf('d.csv', 'other\n1');
    const out = shareRule([a, b, c, d], 0, 'service.name');
    expect(out[1]!.mapping['service.name']).toEqual({ kind: 'column', column: 'SVC' });
    expect(out[2]!.mapping['service.name']).toEqual({ kind: 'column', column: 'z' });
    expect(out[3]!.mapping['service.name']).toBeUndefined();
  });

  it('names the files a choice could go to, and copies only to the ones agreed to', () => {
    const gw = { ...groupOf('gw.csv', 'peer,uri\n1,2'), mapping: { 'destination.address': { kind: 'column', column: 'peer' } } } as CsvGroup;
    const svc = groupOf('svc.csv', 'peer,path\n1,2');
    const same = { ...groupOf('same.csv', 'peer\n1'), mapping: { 'destination.address': { kind: 'column', column: 'peer' } } } as CsvGroup;
    // same.csv already has that choice, so it is not asked about
    expect(shareTargets([gw, svc, same], 0, 'destination.address')).toEqual([1]);
    expect(shareRule([gw, svc, same], 0, 'destination.address', [])[1]!.mapping['destination.address']).toBeUndefined();
    expect(shareRule([gw, svc, same], 0, 'destination.address', [1])[1]!.mapping['destination.address']).toEqual({ kind: 'column', column: 'peer' });
  });
});

describe('CSV values', () => {
  const columns = ['date', 'time', 'url', 'req'];
  const row = ['2026-11-08', '10:00:00', 'https://shop.example/orders/1?a=1', 'POST /cart HTTP/1.1'];
  const mapping: Mapping = {
    '@timestamp': { kind: 'join', column: 'date', column2: 'time' },
    'url.path': { kind: 'url_path', column: 'url' },
    'service.name': { kind: 'path_prefix' },
    'http.request.method': { kind: 'request_line', column: 'req' },
    'host.name': { kind: 'fixed', value: ' ' },
    'client.ip': { kind: 'column', column: 'missing' },
  };
  it('builds each rule the way Vector does', () => {
    expect(csvCell(mapping, columns, '@timestamp', row)).toBe('2026-11-08 10:00:00');
    expect(csvCell(mapping, columns, 'url.path', row)).toBe('/orders/1');
    expect(csvCell(mapping, columns, 'service.name', row)).toBe('orders');
    expect(csvCell(mapping, columns, 'http.request.method', row)).toBe('POST');
    expect(csvCell(mapping, columns, 'host.name', row)).toBeNull();
    expect(csvCell(mapping, columns, 'client.ip', row)).toBeNull();
  });

  it('asks only for API list, host and flow fields without a value, and names the optional ones not found', () => {
    const g = suggestGroup(groupOf('m.csv', 'time,service,method,path\n1,order,GET,/a\n2,,GET,/b'), fields, [], [], true);
    const missing = missingFields(fields, n => csvResolve(g, n)).map(f => f.name);
    expect(missing).toContain('client.ip');
    expect(missing).not.toContain('service.name');
    expect(missing.every(n => ['required', 'host', 'flow'].includes(fields.find(f => f.name === n)!.group))).toBe(true);
    expect(missing).toContain('host.name');
    // a missing status code only leaves the status counts empty: not asked for
    expect(missing).not.toContain('http.response.status_code');
    expect(csvResolve(g, 'service.name')).toMatchObject({ hit: 1, total: 2, first: 'order' });
    const optional = optionalNotFound(fields, g).map(f => f.name);
    expect(optional).toContain('http.request.id');
    expect(optional).not.toContain('http.request.body.content');
  });

  it('says why a field is empty and keeps only set rules', () => {
    expect(emptyLabel(true, false)).toBe('Leave empty');
    expect(emptyLabel(false, true)).toBe('Left empty');
    expect(emptyLabel(false, false)).toBe('No column found');
    expect(rulesOf({ a: null, b: { kind: 'column', column: '' }, c: { kind: 'fixed', value: 'x' } })).toEqual({ c: { kind: 'fixed', value: 'x' } });
  });
});

describe('syslog and Kafka keys', () => {
  const samples: StreamSample[] = [
    { received_at: 1, format: 'json', fields: { ts: '2026-11-08T01:00:00Z', svc: 'order', request: 'GET /orders/1 HTTP/1.1', dest: 'db:5432' }, envelope: { hostname: 'pc1', appname: 'nginx' } },
    { received_at: 2, format: 'json', fields: { svc: 'cart', method: 'POST', path: '/cart' }, envelope: { hostname: 'pc2', appname: 'nginx' } },
  ];
  const defaults = {
    '@timestamp': { kind: 'alias' as const, keys: ['@timestamp', 'ts'] },
    'service.name': { kind: 'alias' as const, keys: ['service', 'svc'] },
    'http.request.method': { kind: 'alias' as const, keys: ['method'] },
    'url.path': { kind: 'alias' as const, keys: ['path'] },
  };

  it('suggests one key per field, the saved one first when messages have it', () => {
    const choice = suggestStream(fields, samples, defaults, { 'service.name': { kind: 'alias', keys: ['gone', 'svc'] } }, true);
    expect(choice['@timestamp']).toEqual(['ts']);
    expect(choice['service.name']).toEqual(['svc']);
    expect(choice['trace.id']).toEqual([]);
    expect(Object.values(choice).every(keys => keys.length <= 1)).toBe(true);
  });

  it('falls back to the syslog header, the request line and the destination address', () => {
    const choice = { 'url.path': ['path'], 'http.request.method': ['method'], 'destination.address': ['dest'] };
    expect(streamResolve('syslog', {}, samples, 'host.name')).toMatchObject({ first: 'pc1', hit: 2, from: 'from the syslog header' });
    expect(streamResolve('kafka', {}, samples, 'host.name')).toMatchObject({ first: null, hit: 0 });
    expect(streamResolve('kafka', choice, samples, 'url.path')).toMatchObject({ first: '/orders/1', hit: 2, from: 'from "request"' });
    expect(streamResolve('kafka', choice, samples, 'destination.port')).toMatchObject({ first: '5432', hit: 1, from: 'from destination.address' });
  });
});

describe('field purposes and Kafka periods', () => {
  it('names each asked group by the result it serves', () => {
    expect(GROUP_PURPOSE).toEqual({ required: 'API list', host: 'Hosts', flow: 'Flow' });
    expect(fields.find(f => f.name === 'host.name')!.group).toBe('host');
    expect(fields.filter(f => f.group === 'required').map(f => f.name)).toEqual(['@timestamp', 'service.name', 'http.request.method', 'url.path']);
  });

  it('marks stream coverage as counted over parsed messages only', () => {
    const samples: StreamSample[] = [
      { received_at: 1, format: 'json', fields: { svc: 'order' } },
      { received_at: 2, format: 'unparsed', text: 'not json' },
    ];
    expect(streamResolve('kafka', { 'service.name': ['svc'] }, samples, 'service.name')).toMatchObject({ hit: 1, total: 1, parsedOnly: true });
  });

  it('shows saved dates as whole days in the minute inputs and names the group like backend', () => {
    expect(periodInput('2026-11-07', 'from')).toBe('2026-11-07T00:00');
    expect(periodInput('2026-11-07', 'until')).toBe('2026-11-07T23:59');
    expect(periodInput('2026-11-07T10:30', 'from')).toBe('2026-11-07T10:30');
    expect(periodInput('', 'from')).toBe('');
    expect(liveGroup({ group_id: 'sade', period_from: '2026-11-07T10:30', period_until: '2026-11-08' })).toBe('sade-period-20261107T1030-20261108');
    expect(liveGroup({ group_id: 'sade', period_until: '2026-11-08T09:00' })).toBe('sade-period-start-20261108T0900');
    expect(liveGroup({ group_id: 'sade' })).toBe('sade');
  });
});

describe('Kafka security form', () => {
  const form: KafkaForm = {
    bootstrap_servers: 'kafka:9094', topics: 'app-logs', group_id: 'sade', auto_offset_reset: 'earliest', period_from: '', period_until: '',
    security_protocol: 'SASL_SSL', sasl_mechanism: 'SCRAM-SHA-512', sasl_username: 'sade', ssl_verify_hostname: true,
    secrets: { sasl_password: 'pw', ssl_ca_pem: '-----BEGIN CERTIFICATE-----' }, clear_secrets: [], timezone: '', topic_timezones: {},
  };

  it('sends only the secrets the protocol uses, and an empty one keeps what is saved', () => {
    expect(kafkaBody(form)).toMatchObject({ security_protocol: 'SASL_SSL', sasl_password: 'pw', ssl_ca_pem: '-----BEGIN CERTIFICATE-----', clear_secrets: [] });
    expect(kafkaBody(form)).not.toHaveProperty('secrets');
    const sasl = kafkaBody({ ...form, security_protocol: 'SASL_PLAINTEXT', clear_secrets: ['ssl_ca_pem', 'sasl_password'] });
    expect(sasl).not.toHaveProperty('ssl_ca_pem');
    expect(sasl.clear_secrets).toEqual(['sasl_password']);
    expect(kafkaBody({ ...form, secrets: { sasl_password: '' } })).not.toHaveProperty('sasl_password');
  });

  it('asks for a new check when a secret or security setting changes', () => {
    const key = kafkaFormKey(form);
    expect(kafkaFormKey({ ...form, secrets: { ...form.secrets, sasl_password: 'other' } })).not.toBe(key);
    expect(kafkaFormKey({ ...form, ssl_verify_hostname: false })).not.toBe(key);
    expect(kafkaFormKey({ ...form })).toBe(key);
  });
});

describe('log line files', () => {
  // Made-up Caddy, nginx and Traefik lines (example.com and documentation addresses).
  const CADDY = JSON.stringify({
    level: 'info', ts: 1735725600.123456, logger: 'http.log.access.log0', msg: 'handled request',
    request: { remote_ip: '10.0.0.5', client_ip: '203.0.113.45', method: 'GET', host: 'example.com', uri: '/search?q=a', headers: { 'User-Agent': ['curl/8.0'] } },
    status: 200, size: 10, duration: 0.001, resp_headers: {},
  });
  const NGINX = '203.0.113.9 - - [01/Jan/2025:10:00:02 +0000] "GET /static/app.js HTTP/1.1" 200 512 "-" "curl/8.0"';

  it('reads Caddy JSON flattened, Caddy console lines, and nginx lines', () => {
    const caddy = readLine(CADDY)!;
    expect(caddy.format).toBe('json');
    expect(caddy.fields).toMatchObject({ 'request.method': 'GET', 'request.uri': '/search?q=a', 'request.client_ip': '203.0.113.45', 'request.host': 'example.com', status: 200 });
    // arrays stay values; an empty object stays a key, as vector's flatten reads them
    expect(caddy.fields['request.headers.User-Agent']).toEqual(['curl/8.0']);
    expect(caddy.fields.resp_headers).toEqual({});
    const console = readLine('2025/01/01 10:00:00.123\t\u001b[34mINFO\u001b[0m\thttp.log.access\thandled request\t{"request": {"method": "POST", "uri": "/a"}, "status": 201}')!;
    expect(console.format).toBe('console');
    expect(console.fields).toMatchObject({ ts: '2025-01-01T10:00:00.123Z', 'request.method': 'POST', status: 201 });
    expect(readLine(NGINX)).toEqual({ format: 'access', fields: { '@timestamp': '01/Jan/2025:10:00:02 +0000', request: 'GET /static/app.js HTTP/1.1', 'http.response.status_code': '200', 'client.ip': '203.0.113.9' } });
    expect(readLine('Caddy started, serving example.com')).toBeNull();
    expect(readLine('[1, 2]')).toBeNull();
  });

  it('tells log line files from CSV by extension, then by the first line', () => {
    expect(isLinesFile('access.jsonl', 'time,path')).toBe(true);
    expect(isLinesFile('caddy.log', '')).toBe(true);
    expect(isLinesFile('export.csv', CADDY)).toBe(false);
    expect(isLinesFile('export.txt', `\n${CADDY}\n`)).toBe(true);
    expect(isLinesFile('export.txt', NGINX)).toBe(true);
    expect(isLinesFile('export.txt', 'time,service,path\n2026-11-08,order,/a')).toBe(false);
  });

  it('counts the lines it read and leaves out a line cut at the end of the head', () => {
    const text = `${CADDY}\n\nnot a log line\n${NGINX}\n{"cut": `;
    const big = readLinesHead({ name: 'a.jsonl', size: 10 * 1024 * 1024 } as File, text);
    expect([big.lines, big.unread, big.samples.length]).toEqual([3, 1, 2]);
    const whole = readLinesHead({ name: 'a.jsonl', size: text.length } as File, text);
    expect([whole.lines, whole.unread]).toEqual([4, 2]);
  });

  it('saves the picked key first, then the suggested keys, and a typed service name', () => {
    const defaults = { 'url.path': { kind: 'alias' as const, keys: ['url.path', 'path', 'request.uri'] }, 'client.ip': { kind: 'alias' as const, keys: ['client.ip'] } };
    // client.ip was left empty by hand; a field with no key found keeps the suggested keys
    expect(linesMappingOf({ 'url.path': ['request.uri'], 'client.ip': [], 'host.name': ['request.host'] }, defaults, ' shop-web ',
                          undefined, new Set(['client.ip']))).toEqual({
      'url.path': { kind: 'alias', keys: ['request.uri', 'url.path', 'path'] },
      'host.name': { kind: 'alias', keys: ['request.host'] },
      'service.name': { kind: 'fixed', value: 'shop-web' },
    });
    expect(linesMappingOf({ 'service.name': ['service'] }, {}, '')).toEqual({ 'service.name': { kind: 'alias', keys: ['service'] } });
    // a gateway's lines: its name, service.type gateway, and the service behind it when typed
    expect(linesMappingOf({}, {}, 'caddy', { on: true, upstream: ' shop-web ' })).toEqual({
      'service.name': { kind: 'fixed', value: 'caddy' },
      'service.type': { kind: 'fixed', value: 'gateway' },
      'destination.address': { kind: 'fixed', value: 'shop-web' },
    });
    expect(linesMappingOf({ 'destination.address': ['upstream'] }, {}, 'caddy', { on: true, upstream: '' })['destination.address'])
      .toEqual({ kind: 'alias', keys: ['upstream'] });
  });
});
