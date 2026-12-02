// Log line files (JSON lines such as Caddy's access log, nginx or Apache access logs): pick a key per field from the
// lines read at the start of the files, like a Kafka mapping, and type the service name. vector reads every line
// with the keys saved here (backend log_mapping.lines_vrl).
import { useT } from '../../i18n/i18n';
import {
  STREAM_BODY_KEYS,
  emptyLabel,
  parsed,
  streamKeys,
  streamResolve,
  type LinesFile,
  type LogField,
  type Resolved,
  type StreamChoice,
  type StreamSample,
} from '../../logs/model';
import { FillNote, Help, MapTables, Note, inputClass, selectClass } from './parts';
import { cn } from '@/lib/utils';

export interface LinesChoice {
  choice: StreamChoice;
  cleared: Set<string>;
  highlight: string[];
  // the service name typed on the screen; null: read from the key in choice['service.name']
  service: string | null;
  // The lines are a gateway's (a reverse proxy such as Caddy in front of the app): `service` names the gateway, every
  // line is service.type gateway, and `upstream` (when typed) is the service behind it. Log analysis then gives the
  // APIs to that service and Flow draws clients -> gateway -> service.
  gateway: boolean;
  upstream: string;
  // the environment (prod, staging) the gateway serves: its lines then attest access for priority, like the Kafka
  // gateway profile. Empty: no attestation.
  environment: string;
}

export const linesSamples = (files: LinesFile[]): StreamSample[] => files.flatMap(f => f.samples);

// Caddy's access log lines name their logger http.log.access(.logN).
export const isCaddy = (samples: StreamSample[]) => parsed(samples).some(s => String(s.fields.logger ?? '').startsWith('http.log.access'));

const fixed = (samples: StreamSample[], value: string): Resolved => {
  const total = parsed(samples).length;
  const v = value.trim();
  return { first: v || null, hit: v ? total : 0, total, parsedOnly: true };
};

// Value and coverage of a field over the sample lines, as vector will resolve them.
export function linesResolve(c: LinesChoice, samples: StreamSample[], name: string): Resolved {
  if (name === 'service.name' && c.service !== null) return fixed(samples, c.service);
  if (c.gateway && name === 'service.type') return fixed(samples, 'gateway');
  if (c.gateway && name === 'destination.address' && c.upstream.trim()) return fixed(samples, c.upstream);
  return streamResolve('kafka', c.choice, samples, name);
}

export function LinesMap({ fields, files, value, onChange }: {
  fields: LogField[];
  files: LinesFile[];
  value: LinesChoice;
  onChange: (fn: (c: LinesChoice) => LinesChoice) => void;
}) {
  const t = useT();
  const samples = linesSamples(files);
  const keys = streamKeys(samples);
  const read = files.reduce((n, f) => n + f.lines, 0);
  const unread = files.reduce((n, f) => n + f.unread, 0);
  const formats = new Set(samples.map(s => s.format));
  const pick = (field: string, key: string) =>
    onChange(c => {
      const cleared = new Set(c.cleared);
      if (key) cleared.delete(field);
      else cleared.add(field);
      return { ...c, choice: { ...c.choice, [field]: key ? [key] : [] }, cleared, highlight: c.highlight.filter(x => x !== field) };
    });
  return (
    <>
      <p className={cn('m-0 text-[14px]', unread ? 'text-amber' : 'text-muted-foreground')}>
        {t('Read {n} lines from the start of the files: {m} parsed, {k} not read', { n: read, m: read - unread, k: unread })}
      </p>
      {formats.has('console') && <Help>{t('Caddy console lines are read as JSON; their time is read as UTC, the Caddy default.')}</Help>}
      {unread > 0 && <Note>{t('Lines that are neither JSON nor an nginx or Apache access log are not stored.')}</Note>}
      <Help>{t('Keys found in the lines. Suggestions come from common key names (Caddy, Traefik, nginx); check each value. Other formats in the same file are read with the suggested keys too.')}</Help>
      <div className="flex flex-col gap-2 border border-line px-4 py-3">
        <label className="flex items-center gap-2 text-[14.5px] font-semibold">
          <input
            type="checkbox"
            checked={value.gateway}
            onChange={e => {
              const on = e.target.checked;
              onChange(c => ({ ...c, gateway: on, service: on ? (c.service || 'caddy') : c.service }));
            }}
          />
          {t('A gateway (reverse proxy) in front of a service wrote these lines')}
        </label>
        {value.gateway && (
          <>
            <div className="flex flex-wrap items-center gap-2 text-[14px]">
              <span className="w-56 text-muted-foreground">{t('Service behind the gateway')}</span>
              <input
                className={cn(inputClass, 'flex-1')}
                value={value.upstream}
                maxLength={256}
                aria-label={t('Service behind the gateway')}
                aria-invalid={value.highlight.includes('destination.address') || undefined}
                placeholder={t('The name the code scan gives it, for example shop-web')}
                onChange={e => {
                  const v = e.target.value;
                  onChange(c => ({ ...c, upstream: v, highlight: c.highlight.filter(x => x !== 'destination.address') }));
                }}
              />
            </div>
            <div className="flex flex-wrap items-center gap-2 text-[14px]">
              <span className="w-56 text-muted-foreground">{t('Environment of the gateway')}</span>
              <input
                className={cn(inputClass, 'w-40')}
                value={value.environment}
                maxLength={64}
                aria-label={t('Environment of the gateway')}
                placeholder="prod"
                onChange={e => {
                  const v = e.target.value.toLowerCase();
                  onChange(c => ({ ...c, environment: v }));
                }}
              />
            </div>
            <Help>{t('With an environment, each line records which client reached which service through the gateway (the forwarded client only when the peer of the gateway is inside the network). It counts as confirmed access only when the lines carry the upstream status (Caddy log_append upstream_status).')}</Help>
            <Help>{t('The gateway name goes in service.name and the service behind it in destination.address, so the APIs belong to that service and Flow shows clients, the gateway and the service. Leave it empty when the lines carry the upstream (Caddy log_append upstream).')}</Help>
          </>
        )}
      </div>
      <FillNote fill={value.highlight} />
      <MapTables
        fields={fields}
        sourceLabel="Key"
        fill={value.highlight}
        value={f => linesResolve(value, samples, f.name)}
        source={(f, miss) => {
          const body = STREAM_BODY_KEYS[f.name];
          if (body)
            return (
              <td className="px-3 py-2 align-middle text-[14px]">
                <span className="text-muted-foreground">{t('Read automatically from')}</span> <span className="font-mono">{body.join(', ')}</span>
              </td>
            );
          const key = value.choice[f.name]?.[0] ?? '';
          const service = f.name === 'service.name';
          const fixed = service && value.service !== null;
          return (
            <td className="px-3 py-2 align-middle">
              <div className="flex gap-1.5">
                <select
                  className={cn(selectClass, fixed ? 'w-40 shrink-0' : 'w-full')}
                  aria-invalid={miss || undefined}
                  aria-label={t('Key for {field}', { field: f.name })}
                  value={fixed ? 'fixed' : key}
                  onChange={e => {
                    const v = e.target.value;
                    if (service) onChange(c => ({ ...c, service: v === 'fixed' ? (c.service ?? '') : null }));
                    pick(f.name, v === 'fixed' ? '' : v);
                  }}
                >
                  <option value="">{t(emptyLabel(!!key, value.cleared.has(f.name)))}</option>
                  {service && <option value="fixed">{t('Type a name')}</option>}
                  <optgroup label={t('Keys in the lines')}>
                    {keys.map(k => (
                      <option key={k} value={k}>{k}</option>
                    ))}
                  </optgroup>
                </select>
                {fixed && (
                  <input
                    className={cn(inputClass, 'flex-1')}
                    value={value.service ?? ''}
                    maxLength={256}
                    placeholder={t('Service name for every line')}
                    aria-label={t('Service name for every line')}
                    onChange={e => {
                      const v = e.target.value;
                      onChange(c => ({ ...c, service: v, highlight: c.highlight.filter(x => x !== 'service.name') }));
                    }}
                  />
                )}
              </div>
            </td>
          );
        }}
      />
    </>
  );
}
