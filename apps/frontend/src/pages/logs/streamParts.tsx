// Kafka and syslog pieces added 11-09 (Notion Q3, Q4, Q6): what happened to the messages (received, stored, dropped by
// reason, with examples), a time zone per source and topic, a service name per Kafka topic, and plaintext syslog.
import type { ReactNode } from 'react';
import { formatAgo } from '../../components/values';
import { useT } from '../../i18n/i18n';
import type { DroppedSample, StreamCounts } from '../../logs/api';
import { Help, Note, Tiles, inputClass, selectClass } from './parts';
import { cn } from '@/lib/utils';

// Why a message was not stored (backend stream_source.DROP_REASONS) and what to do about it.
export const DROP_REASONS: Record<string, { label: string; help: string }> = {
  unparsed: {
    label: 'Format not readable',
    help: 'Not JSON and not an nginx or Apache access log. Check the examples: other formats (IIS, CEF, key=value only) are not read yet.',
  },
  not_http: {
    label: 'Not an HTTP request',
    help: 'No method, path, destination or trace in the message, such as application or system logs. Inventory and Flows do not need them. If they are requests, map their keys.',
  },
  too_old: { label: 'Older than the retention', help: 'The log time is older than the log retention (SADE_LOG_RETENTION_DAYS), so it would be deleted at once.' },
  period: { label: 'Outside the period', help: 'The log time is outside the period set on the connection.' },
  already_read: { label: 'Stored by an earlier period', help: 'Read again for a new period, but an earlier period already stored it.' },
  not_allowed: { label: 'Sender not allowed', help: 'Came to the plaintext port from an address that is not in the allow list.' },
};

const n = (v: number) => v.toLocaleString('en-US');

export const droppedTotal = (c: StreamCounts | null | undefined) => (c ? Object.values(c.dropped).reduce((a, b) => a + b, 0) : 0);

// One line for Log Sources: "Received 1,000, stored 950, dropped 50".
export function CountsLine({ counts }: { counts: StreamCounts | null | undefined }) {
  const t = useT();
  if (!counts) return null;
  const dropped = droppedTotal(counts);
  return (
    <div className={cn('text-[13.5px]', dropped ? 'text-amber' : 'text-muted-foreground')}>
      {t('Received {r}, stored {s}, dropped {d}', { r: n(counts.received), s: n(counts.stored), d: n(dropped) })}
    </div>
  );
}

export function StreamCountsView({ counts, dropped }: { counts: StreamCounts | null | undefined; dropped: DroppedSample[] }) {
  const t = useT();
  if (!counts) return null;
  const total = droppedTotal(counts);
  const reasons = Object.entries(counts.dropped).filter(([, v]) => v > 0);
  return (
    <div className="flex flex-col gap-2">
      <h3 className="text-[15px] font-semibold">{t('Messages since Vector loaded the mapping')}</h3>
      <Tiles items={[['Messages received', n(counts.received)], ['Messages stored', n(counts.stored)], ['Messages dropped', n(total), total > 0]]} />
      <Help>{t('Counted by Vector. They start again from 0 when Vector restarts or the mapping is saved again. ClickHouse keeps one row per log line, so stored lines it already had do not add rows.')}</Help>
      {reasons.length > 0 && (
        <table className="w-full text-[14.5px]">
          <thead>
            <tr className="border-b border-line text-left text-[13.5px] text-muted-foreground">
              <th className="px-3 py-2 font-normal">{t('Why it was not stored')}</th>
              <th className="px-3 py-2 text-right font-normal">{t('Messages')}</th>
              <th className="px-3 py-2 font-normal">{t('What to do')}</th>
            </tr>
          </thead>
          <tbody>
            {reasons.map(([reason, v]) => (
              <tr key={reason}>
                <td className="px-3 py-2">{t(DROP_REASONS[reason]?.label ?? reason)}</td>
                <td className="px-3 py-2 text-right tabular-nums">{n(v)}</td>
                <td className="px-3 py-2 text-[14px] text-muted-foreground">{t(DROP_REASONS[reason]?.help ?? '')}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {dropped.length > 0 && (
        <>
          <h3 className="text-[15px] font-semibold">{t('Recent messages that were not stored')}</h3>
          <Help>{t('Known forms of sensitive data are hidden inside Vector before the examples reach this screen.')}</Help>
          <div className="overflow-x-auto rounded-md border border-line">
            <table className="w-full table-fixed text-[14px]">
              <tbody>
                {dropped.slice(0, 10).map((d, i) => (
                  <tr key={i}>
                    <td className="w-[14%] px-3 py-2 text-muted-foreground">{formatAgo(new Date(d.received_at * 1000).toISOString(), t)}</td>
                    <td className="w-[20%] px-3 py-2">{t(DROP_REASONS[d.reason]?.label ?? d.reason)}</td>
                    <td className="truncate px-3 py-2 font-mono text-[13.5px]" title={d.text}>{d.text}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}

// IANA names the browser knows; a short list when it cannot tell.
const ZONES: string[] = (() => {
  try {
    const all = (Intl as unknown as { supportedValuesOf?: (k: string) => string[] }).supportedValuesOf?.('timeZone');
    if (all?.length) return all.includes('UTC') ? all : ['UTC', ...all];
  } catch {
    /* older browsers */
  }
  return ['UTC', 'Asia/Seoul', 'Asia/Tokyo', 'Asia/Singapore', 'Europe/London', 'America/New_York', 'America/Los_Angeles'];
})();

export function ZoneSelect({ id, value, onChange, fallback, label }: { id?: string; value: string; onChange: (v: string) => void; fallback: string; label?: string }) {
  const t = useT();
  return (
    <select id={id} aria-label={label} className={cn(selectClass, 'max-w-[320px]')} value={value} onChange={e => onChange(e.target.value)}>
      <option value="">{t('SADE default ({zone})', { zone: fallback })}</option>
      {ZONES.map(z => (
        <option key={z} value={z}>{z}</option>
      ))}
    </select>
  );
}

function Labeled({ id, label, help, children }: { id: string; label: string; help?: string; children: ReactNode }) {
  const t = useT();
  return (
    <div className="flex flex-col gap-1">
      <label htmlFor={id} className="text-[14.5px] font-medium">{t(label)}</label>
      {children}
      {help && <p className="text-[13.5px] text-muted-foreground">{t(help)}</p>}
    </div>
  );
}

export function SourceZone({ value, onChange, fallback }: { value: string; onChange: (v: string) => void; fallback: string }) {
  return (
    <Labeled id="src-zone" label="Log time zone" help="Used for log times written without a time zone (2026-11-09 10:00:00, RFC 3164 headers). Times with Z or an offset are kept as they are.">
      <ZoneSelect id="src-zone" value={value} onChange={onChange} fallback={fallback} />
    </Labeled>
  );
}

// Kafka: a different zone for some topics (servers abroad, a team that logs in UTC).
export function TopicZones({ topics, value, onChange, fallback }: { topics: string[]; value: Record<string, string>; onChange: (v: Record<string, string>) => void; fallback: string }) {
  const t = useT();
  if (topics.length < 2) return null;
  return (
    <details className="rounded-md border border-line px-3 py-2" open={Object.keys(value).length > 0}>
      <summary className="cursor-pointer text-[14.5px] font-medium">{t('A different time zone for some topics')}</summary>
      <table className="mt-2 w-full text-[14.5px]">
        <tbody>
          {topics.map(topic => (
            <tr key={topic}>
              <td className="px-2 py-1.5 font-mono">{topic}</td>
              <td className="px-2 py-1.5">
                <ZoneSelect
                  label={t('Time zone of topic {topic}', { topic })}
                  value={value[topic] ?? ''}
                  fallback={fallback}
                  onChange={z => {
                    const next = { ...value };
                    if (z) next[topic] = z;
                    else delete next[topic];
                    onChange(next);
                  }}
                />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </details>
  );
}

// Kafka: the service every message of a topic belongs to. Wins over the message's own value; empty keeps the mapped
// key, then the topic name.
export function TopicServiceNames({ topics, value, onChange }: { topics: string[]; value: Record<string, string>; onChange: (v: Record<string, string>) => void }) {
  const t = useT();
  if (!topics.length) return null;
  return (
    <div className="flex flex-col gap-2 rounded-md border border-line px-4 py-3">
      <h3 className="text-[15px] font-semibold">{t('Service name per topic')}</h3>
      <Help>{t('When a topic carries the logs of one service, name it here. It wins over the service key of the messages. Left empty: the mapped key, and the topic name when the message has neither a service nor a host.')}</Help>
      <table className="w-full text-[14.5px]">
        <tbody>
          {topics.map(topic => (
            <tr key={topic}>
              <td className="w-[40%] px-2 py-1.5 font-mono">{topic}</td>
              <td className="px-2 py-1.5">
                <input
                  className={cn(inputClass, 'w-full')}
                  aria-label={t('Service name for topic {topic}', { topic })}
                  placeholder={t('From the messages')}
                  value={value[topic] ?? ''}
                  onChange={e => onChange({ ...value, [topic]: e.target.value })}
                />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export interface SyslogForm {
  timezone: string;
  tcp: boolean;
  udp: boolean;
  allow: string;
}

export function syslogFormFrom(conf: Record<string, unknown> | undefined): SyslogForm {
  const plain = (conf?.plain ?? null) as { tcp?: boolean; udp?: boolean; allow?: string[] } | null;
  return {
    timezone: typeof conf?.timezone === 'string' ? conf.timezone : '',
    tcp: !!plain?.tcp,
    udp: !!plain?.udp,
    allow: plain?.allow?.join(', ') ?? '',
  };
}

export const syslogBody = (f: SyslogForm): Record<string, unknown> => ({
  timezone: f.timezone,
  plain: f.tcp || f.udp ? { tcp: f.tcp, udp: f.udp, allow: f.allow } : null,
});

// Plaintext syslog (TCP/UDP) for senders that cannot use TLS. Off by default; an allow list is required.
export function SyslogPlain({ form, onChange, bind, port }: { form: SyslogForm; onChange: (p: Partial<SyslogForm>) => void; bind: string; port: number }) {
  const t = useT();
  const on = form.tcp || form.udp;
  const local = bind === '127.0.0.1' || bind === 'localhost';
  return (
    <div className="flex flex-col gap-2 rounded-md border border-line px-4 py-3">
      <h3 className="text-[15px] font-semibold">{t('Plaintext syslog (internal network only)')}</h3>
      <Help>{t('For network devices and servers that cannot send over TLS. Messages travel unencrypted and the sender is not authenticated, so use it only inside the company network.')}</Help>
      <div className="flex gap-4 text-[14.5px]">
        <label className="flex items-center gap-2">
          <input type="checkbox" checked={form.tcp} onChange={e => onChange({ tcp: e.target.checked })} />
          TCP
        </label>
        <label className="flex items-center gap-2">
          <input type="checkbox" checked={form.udp} onChange={e => onChange({ udp: e.target.checked })} />
          UDP
        </label>
      </div>
      {on && (
        <>
          <Note>{t('Internal network only: anyone who can reach this port can send logs that change Inventory and Flows.')}</Note>
          <Labeled id="sl-allow" label="Senders allowed" help="IP addresses or networks, separated by commas (10.0.0.0/8, 192.168.1.20). Other addresses: TCP connections are refused, UDP messages are dropped and counted.">
            <input id="sl-allow" className={inputClass} value={form.allow} placeholder="10.0.0.0/8" autoComplete="off" onChange={e => onChange({ allow: e.target.value })} />
          </Labeled>
          {form.udp && <Help>{t('UDP has no connection to refuse: other senders are dropped after they arrive. Block them at the DOCKER-USER chain or the front firewall too (Docker ports bypass ufw).')}</Help>}
          <p className="text-[14px]">
            {t('Port on this server: {bind}:{port} (TCP and UDP).', { bind, port })}
          </p>
          {local && <Note tone="danger">{t('The port is open to this server only. To receive from other servers, set SADE_SYSLOG_PLAIN_BIND=0.0.0.0 (and SADE_SYSLOG_PLAIN_PORT=514) in .env and run docker compose up -d again.')}</Note>}
        </>
      )}
    </div>
  );
}
