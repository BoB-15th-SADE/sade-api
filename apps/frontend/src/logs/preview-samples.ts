import type { StreamSample, StreamSource } from './model';

const examples = [
  { timestamp: '2026-11-23T09:12:03Z', service: 'transfer-service', method: 'POST', path: '/v1/transfers', status: 200 },
  { timestamp: '2026-11-23T09:12:05Z', service: 'partner-service', method: 'GET', path: '/open-banking/v1/accounts/48261', status: 200 },
];

export function previewCsv() {
  const lines = [Object.keys(examples[0]!).join(','), ...examples.map(row => Object.values(row).join(','))];
  return new File([lines.join('\n')], 'gateway-access.csv', { type: 'text/csv' });
}

export function previewMessages(source: StreamSource, topics: string[]): StreamSample[] {
  return examples.flatMap((fields, index) => {
    const topic = index === 0 ? 'gateway.requests' : 'partner.requests';
    if (source === 'kafka' && !topics.includes(topic)) return [];
    const envelope: StreamSample['envelope'] = source === 'kafka'
      ? { topic, partition: 0, offset: 80 + index }
      : { hostname: 'gateway-01', appname: fields.service, severity: 'info' };
    return [{
      fields, envelope, format: 'json', received_at: Date.parse(fields.timestamp) / 1000,
    }];
  });
}
