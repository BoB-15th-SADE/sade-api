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
}

export const linesSamples = (files: LinesFile[]): StreamSample[] => files.flatMap(f => f.samples);

// Value and coverage of a field over the sample lines, as vector will resolve them.
export function linesResolve(c: LinesChoice, samples: StreamSample[], name: string): Resolved {
  if (name === 'service.name' && c.service !== null) {
    const total = parsed(samples).length;
    const v = c.service.trim();
    return { first: v || null, hit: v ? total : 0, total, parsedOnly: true };
  }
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
      {formats.has('console') && <Help>{t('Caddy console lines are read as JSON; their time is read as UTC, Caddy\'s default.')}</Help>}
      {unread > 0 && <Note>{t('Lines that are neither JSON nor an nginx or Apache access log are not stored.')}</Note>}
      <Help>{t('Keys found in the lines. Suggestions come from common key names (Caddy, Traefik, nginx); check each value. Other formats in the same file are read with the suggested keys too.')}</Help>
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
