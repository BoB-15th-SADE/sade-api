// Pieces shared by the CSV and the syslog / Kafka steps, so every source maps, checks and applies the same way.
import type { ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { Link } from 'react-router';
import { Icon } from '../../components/Icon';
import { Method } from '../../components/values';
import { useLang, useT, type T } from '../../i18n/i18n';
import { ASKED_GROUPS, BODY_FIELDS, GROUP_PURPOSE, LOG_GROUPS, type LogField, type Resolved } from '../../logs/model';
import type { InputsLatest, LogFlow, LogInventory, StreamHealth } from '../../logs/api';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';
import { DASH } from '../../lib/dash';

export const selectClass =
  'h-8 min-w-0 flex-1 rounded-md border border-input bg-card px-2 text-[14px] aria-invalid:border-brand aria-invalid:ring-[3px] aria-invalid:ring-primary-soft';
export const inputClass = 'h-8 min-w-0 rounded-md border border-input bg-card px-2 text-[14px]';

export function Stepper({ steps, current }: { steps: string[]; current: number }) {
  const t = useT();
  return (
    <ol className="flex flex-wrap items-center gap-x-6 gap-y-2" aria-label={t('Steps')}>
      {steps.map((label, k) => {
        const state = current === k + 1 ? 'on' : current > k + 1 ? 'done' : '';
        return (
          <li key={label} aria-current={state === 'on' ? 'step' : undefined} className={cn('flex items-center gap-2 text-[14.5px]', state ? 'text-foreground' : 'text-muted-foreground', state === 'on' && 'font-semibold')}>
            <span className={cn('grid size-6 place-items-center rounded-full border text-[13px]', state === 'on' && 'border-brand bg-brand text-white', state === 'done' && 'border-ok text-ok')}>
              {state === 'done' ? <Icon name="check" className="size-3.5" /> : k + 1}
            </span>
            {t(label)}
          </li>
        );
      })}
    </ol>
  );
}

// Progress bar with named phases. current is the phase under way; phases.length when every phase is done (a phase
// under way is never shown done, even the last one). pct null = still working without a known share.
export function Progress({ phases, current, pct = null }: { phases: string[]; current: number; pct?: number | null }) {
  const t = useT();
  const done = current >= phases.length;
  const width = done ? 100 : pct;
  return (
    <div role="status" aria-live="polite" className="flex flex-col gap-3 rounded-md border border-line bg-sunk px-4 py-3">
      <div className="h-1.5 overflow-hidden rounded-full bg-line">
        <span className={cn('block h-full rounded-full bg-brand transition-[width]', width == null && 'animate-pulse')} style={{ width: `${width == null ? 40 : Math.max(3, width)}%` }} />
      </div>
      <ol className="flex flex-wrap gap-x-5 gap-y-1 text-[13.5px]">
        {phases.map((name, k) => {
          const state = done || k < current ? 'done' : k === current ? 'on' : '';
          return (
            <li key={name} className={cn('flex items-center gap-1.5', state ? 'text-foreground' : 'text-muted-foreground')}>
              <span className={cn('grid size-4 place-items-center rounded-full border', state === 'done' && 'border-ok bg-ok text-white', state === 'on' && 'border-brand')}>
                {state === 'done' && <Icon name="check" className="size-2.5" />}
              </span>
              {t(name)}
            </li>
          );
        })}
      </ol>
    </div>
  );
}

export function Tiles({ items }: { items: [string, ReactNode, boolean?][] }) {
  const t = useT();
  return (
    <div className="grid grid-cols-[repeat(auto-fit,minmax(130px,1fr))] rounded-md border border-line">
      {items.map(([label, value, warn]) => (
        <div key={label} className="min-w-0 border-l border-line px-4 py-2.5 first:border-l-0">
          <div className="text-[13.5px] text-muted-foreground">{t(label)}</div>
          <div className={cn('text-[20px] tabular-nums', warn && 'text-amber')}>{value}</div>
        </div>
      ))}
    </div>
  );
}

export function Note({ children, tone = 'info' }: { children: ReactNode; tone?: 'info' | 'danger' }) {
  return (
    <div role={tone === 'danger' ? 'alert' : 'status'} className={cn('flex items-start gap-2 rounded-md px-3 py-2 text-[14px]', tone === 'danger' ? 'bg-danger-bg text-danger' : 'bg-primary-softer text-primary-text')}>
      <Icon name={tone === 'danger' ? 'alert' : 'info'} className="mt-0.5 size-4 shrink-0" />
      <div className="min-w-0">{children}</div>
    </div>
  );
}

export const Help = ({ children }: { children: ReactNode }) => <p className="text-[14px] text-muted-foreground">{children}</p>;

export function Actions({ children }: { children: ReactNode }) {
  return <div className="flex flex-wrap items-center justify-end gap-2 pt-1">{children}</div>;
}

// Each field goes by its schema name, the name a log field request uses too; under it, what the field is for
// (English, Korean).
export const FIELD_HINT: Record<string, [string, string]> = {
  '@timestamp': ['Request time: when the API was first and last seen', '요청 시각 → API 처음, 마지막 발견 시각'],
  'event.category': ['Log category: database marks a database call', '로그 분류. database면 DB 호출로 봄'],
  'service.name': ['Service that wrote this log: the API service, a Flow node', '이 로그를 남긴 서비스 → API의 서비스, Flow 노드'],
  'service.type': ['Tells gateway logs apart (gateway, proxy, ingress, lb)', '게이트웨이 로그인지 가림 (gateway, proxy, ingress, lb)'],
  'network.direction': ['egress: a call this service sent, drawn as a Flow line', 'egress = 나가는 호출 → Flow 선을 그림'],
  'trace.id': ['ID shared by one request: trace lines, no double counting', '요청 하나의 공통 ID → trace 선, 중복 제거'],
  'span.id': ['ID of this step: links it to its children', '이 단계의 ID → 자식과 이어 붙일 때'],
  'parent.id': ['Span ID of the calling step; empty on the first request', '부모 단계의 span ID. 최초 요청이면 비어 있음'],
  'http.request.id': ['Matches the same request in two logs: no double counting', '같은 요청 맞추기 → 호출 수 중복 제거'],
  'destination.address': ['Where the call went: where the Flow line ends: a service, database or external host', '어디로 보냈는지 → 선의 도착, DB, 외부 구분'],
  'destination.port': ['A database port marks a database call', 'DB 포트면 DB 호출로 구분'],
  'http.request.method': ['HTTP method: part of the API key', 'HTTP 메서드 → API 목록의 키'],
  'url.path': ['Path, grouped into templates such as /orders/{id}', '경로 → /orders/{id} 템플릿으로 묶음'],
  'http.response.status_code': ['Response code: 200, 404 and 500 counts per API', '응답 코드 → API별 200, 404, 500 건수'],
  'client.ip': ['IP of the caller: the Clients IP list', '요청 보낸 쪽 IP → Clients IP 목록'],
  'network.forwarded_ip': ['Real user IP from X-Forwarded-For, used before client.ip', 'XFF 실제 사용자 IP → client.ip보다 우선'],
  'host.name': ['Server name: which host a service runs on', '서버 이름 → 서비스가 어느 호스트에서 도는지'],
  'http.request.body.content': ['Request body: masked before storage, sensitive types found', '요청 body → 마스킹 후 저장, 민감 유형 탐지'],
  'http.response.body.content': ['Response body: masked before storage, sensitive types found', '응답 body → 마스킹 후 저장, 민감 유형 탐지'],
  'http.route': ['Route template set by the server, such as /items/{id}', '서버가 정한 경로 템플릿 (예: /items/{id})'],
  'service.version': ['Deployment version the service reports', '서비스가 남긴 배포 버전'],
  'deployment.environment.name': ['Deployment environment the service reports', '서비스가 남긴 운영 환경 이름'],
};
export function useFieldHint() {
  const { lang } = useLang();
  return (f: LogField) => FIELD_HINT[f.name]?.[lang === 'ko' ? 1 : 0] ?? '';
}

// Sample value cell: the first value found; how many sample rows lack it only when some do.
export function ValueCell({ field, r }: { field: LogField; r: Resolved }) {
  const t = useT();
  const empty = r.total ? r.total - r.hit : 0;
  const gap = empty > 0 ? <span className={cn('ml-2 text-[13.5px]', ASKED_GROUPS.includes(field.group) ? 'font-medium text-amber' : 'text-muted-foreground')}>
    {t('{n} rows empty', { n: empty })}</span> : null;
  return (
    <td className="max-w-0 px-3 py-2 align-middle">
      {r.first != null && !BODY_FIELDS.has(field.name) && (
        <span className="line-clamp-1 font-mono text-[13.5px] [overflow-wrap:anywhere]" title={r.first}>{r.first}</span>
      )}
      {gap}
    </td>
  );
}

// Which column feeds each field. The four fields an API needs come first; the rest wait under "More detail".
// The mapping table in three parts (12-06 meeting: as simple as it can be, collecting everything needed):
// required (an API needs them), recommended (who called, which way, where to), and every other field folded away.
// Each field reads by a plain name first, its ECS name under it.
export const RECOMMENDED_FIELDS: readonly string[] = ['network.direction', 'client.ip', 'destination.address'];
export const FIELD_TITLE: Readonly<Record<string, string>> = {
  '@timestamp': 'Request time',
  'service.name': 'Service name',
  'http.request.method': 'HTTP method',
  'url.path': 'Request path',
  'http.response.status_code': 'Status code',
  'network.direction': 'Direction',
  'client.ip': 'Client IP',
  'destination.address': 'Destination (upstream)',
};

export function MapTables({ fields, source, value, fill = [] }: {
  fields: LogField[];
  sourceLabel?: string;
  source: (f: LogField, miss: boolean) => ReactNode;
  value: (f: LogField) => Resolved;
  fill?: string[];
}) {
  const t = useT();
  const fieldHint = useFieldHint();
  const required = fields.filter(f => f.group === 'required');
  const recommended = RECOMMENDED_FIELDS.map(name => fields.find(f => f.name === name)).filter((f): f is LogField => !!f && f.group !== 'required');
  const order = LOG_GROUPS.map(([id]) => id);
  const rest = fields.filter(f => f.group !== 'required' && !RECOMMENDED_FIELDS.includes(f.name))
    .sort((a, b) => order.indexOf(a.group) - order.indexOf(b.group));
  const filled = rest.filter(f => value(f).hit > 0).length;
  const rows = (list: LogField[]) => list.map(f => {
    const miss = fill.includes(f.name) && f.group === 'required';
    const title = FIELD_TITLE[f.name];
    return (
      <tr key={f.name} data-field={f.name} className={cn('border-b border-line last:border-b-0', miss && 'bg-primary-soft [box-shadow:inset_4px_0_0_var(--color-primary)]')}>
        <td className="w-[30%] px-4 py-2.5 align-middle">
          {title && <span className="block text-[14px] font-semibold">{t(title)}</span>}
          <span className={cn('block font-mono [overflow-wrap:anywhere]', title ? 'text-[12px] text-muted-foreground' : 'text-[13.5px] font-medium')}>{f.name}</span>
          {fieldHint(f) && <span className="block text-[12.5px] leading-snug text-muted-foreground">{fieldHint(f)}</span>}
        </td>
        {source(f, miss)}
        <ValueCell field={f} r={value(f)} />
      </tr>
    );
  });
  const head = (title: string, sub: string) => (
    <div className="flex items-baseline gap-2 pt-1">
      <strong className="text-[14.5px]">{t(title)}</strong>
      <span className="text-[13px] text-muted-foreground">{t(sub)}</span>
    </div>
  );
  return (
    <>
      {head('Required', 'Without these, the API list cannot be made')}
      <table className="w-full table-fixed border border-line text-[14.5px]" aria-label={t('Required columns')}>
        <tbody>{rows(required)}</tbody>
      </table>
      {recommended.length > 0 && <>
        {head('Recommended', 'Who called, and where the request went (external access and Flows)')}
        <table className="w-full table-fixed border border-line text-[14.5px]" aria-label={t('Recommended columns')}>
          <tbody>{rows(recommended)}</tbody>
        </table>
      </>}
      {rest.length > 0 && <details className="border border-line">
        <summary className="cursor-pointer px-4 py-3 font-semibold">{t('More detail')}
          <span className="ml-2 font-normal text-muted-foreground">{t('Optional, {n} of {total} set', { n: filled, total: rest.length })}</span></summary>
        <table className="w-full table-fixed border-t border-line text-[14.5px]">
          <tbody>{rows(rest)}</tbody>
        </table>
      </details>}
    </>
  );
}

export function FillNote({ fill }: { fill: string[] }) {
  const t = useT();
  if (!fill.length) return null;
  return <Note>{fill.length === 1 ? t('1 field to fill is marked in blue.') : t('{n} fields to fill are marked in blue.', { n: fill.length })}</Note>;
}

export function Modal({ title, children, actions, onClose, wide = false }: { title: string; children: ReactNode; actions: ReactNode; onClose: () => void; wide?: boolean }) {
  const t = useT();
  // On document.body: inside the page's scroll area the sidebar would cover a wide dialog on a narrow window.
  return createPortal(
    <div className="fixed inset-0 z-50 grid place-items-center bg-black/30 p-4 whitespace-pre-line" onClick={e => e.target === e.currentTarget && onClose()}>
      <div role="dialog" aria-modal="true" aria-label={t(title)} className={cn('flex max-h-[85vh] w-full flex-col rounded-lg border bg-card shadow-card', wide ? 'max-w-[900px]' : 'max-w-[560px]')}>
        <div className="flex items-center justify-between border-b border-line px-5 py-3">
          <h2 className="text-[16px] font-semibold">{t(title)}</h2>
          <Button variant="ghost" size="icon-sm" aria-label={t('Close')} onClick={onClose}>
            <Icon name="close" />
          </Button>
        </div>
        <div className="flex min-h-0 flex-col gap-3 overflow-auto px-5 py-4">{children}</div>
        <div className="flex justify-end gap-2 border-t border-line px-5 py-3">{actions}</div>
      </div>
    </div>,
    document.body,
  );
}

export interface MissingField extends LogField {
  file?: string;
  fileGroup?: number;
}

export function MissingModal({ missing, onFill, onContinue, onClose }: { missing: MissingField[]; onFill: () => void; onContinue: () => void; onClose: () => void }) {
  const t = useT();
  const required = missing.some(f => f.group === 'required');
  const onlyHost = !required && missing.every(f => f.group === 'host');
  const files = missing.some(f => f.file);
  return (
    <Modal
      title={missing.length === 1 ? t('1 field not mapped') : t('{n} fields not mapped', { n: missing.length })}
      onClose={onClose}
      wide
      actions={
        <>
          <Button variant="outline" onClick={onFill}>{t('Fill missing fields')}</Button>
          <Button onClick={onContinue}>{t('Continue anyway')}</Button>
        </>
      }
    >
      <p className={required ? 'text-danger' : 'text-muted-foreground'}>
        {required ? t('The API list can be empty or incomplete.') : onlyHost ? t('Inventory works. Services have no host.') : t('Inventory works. Flows show less.')}
      </p>
      {/* One row per field: field (and what it is for), file, effect. */}
      <table className="w-full text-[14px]">
        <thead>
          <tr className="border-b border-line text-left text-[13.5px] text-muted-foreground">
            <th className="py-1.5 pr-3 font-normal">{t('Field')}</th>
            {files && <th className="py-1.5 pr-3 font-normal">{t('File')}</th>}
            <th className="py-1.5 font-normal">{t('Effect')}</th>
          </tr>
        </thead>
        <tbody>
          {missing.map(f => (
            <tr key={`${f.fileGroup ?? ''}${f.name}`}>
              <td className="py-1.5 pr-3 align-top whitespace-nowrap">
                <span className="font-mono">{f.name}</span>
                {GROUP_PURPOSE[f.group] && (
                  <span className={cn('ml-2 rounded-sm px-1.5 text-[13px]', f.group === 'required' ? 'bg-danger-bg text-danger' : 'bg-amber-bg text-amber')}>{t(GROUP_PURPOSE[f.group]!)}</span>
                )}
              </td>
              {files && <td className="py-1.5 pr-3 align-top font-mono text-[13.5px] whitespace-nowrap text-muted-foreground">{f.file}</td>}
              <td className="py-1.5 align-top text-muted-foreground">{t(f.needs)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </Modal>
  );
}

// A stored row next to where each field came from, so the person in charge can confirm the mapping.
export function CheckModal({ fields, sample, sourceLabel, source, onFix, onClose }: {
  fields: LogField[];
  sample: Record<string, string | number | null>[];
  sourceLabel: string;
  source: (name: string) => { node: ReactNode; mapped: boolean };
  onFix: () => void;
  onClose: () => void;
}) {
  const t = useT();
  const row = sample[0] ?? {};
  const blank = (v: unknown) => v == null || v === '' || v === 0;
  return (
    <Modal
      wide
      title="Check the stored rows"
      onClose={onClose}
      actions={
        <>
          <Button variant="outline" onClick={onFix}>{t('Fix mapping')}</Button>
          <Button onClick={onClose}>{t('Looks right')}</Button>
        </>
      }
    >
      <p className="font-medium">{t('Check that each field has the right value.')}</p>
      <p className="text-muted-foreground">{t('This row went through Vector and is stored in ClickHouse in the SADE schema. Bodies are masked.')}</p>
      <table className="w-full table-fixed text-[14px]">
        <thead>
          <tr className="border-b border-line text-left text-[13.5px] text-muted-foreground">
            <th className="w-[30%] px-2 py-1.5 font-normal">{t('SADE field')}</th>
            <th className="w-[30%] px-2 py-1.5 font-normal">{t(sourceLabel)}</th>
            <th className="px-2 py-1.5 font-normal">{t('Stored value')}</th>
          </tr>
        </thead>
        <tbody>
          {fields.map(f => {
            const s = source(f.name);
            const v = row[f.name];
            const warn = s.mapped && blank(v);
            return (
              <tr key={f.name} className={cn(warn && 'bg-primary-softer')}>
                <td className="px-2 py-1.5 font-mono">{f.name}</td>
                <td className="px-2 py-1.5">
                  {s.node}
                  {warn && <div className="text-[12.5px] font-medium text-brand">{t('No value stored')}</div>}
                </td>
                <td className="px-2 py-1.5 font-mono [overflow-wrap:anywhere]">{blank(v) ? null : String(v)}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </Modal>
  );
}

export function StatusCodes({ counts }: { counts: Record<string, number> }) {
  const codes = Object.keys(counts);
  if (!codes.length) return <span className="text-muted-foreground">{DASH}</span>;
  return (
    <span className="flex flex-wrap gap-1">
      {codes.map(c => (
        <span key={c} className={cn('rounded-sm px-1.5 text-[13px]', c >= '500' ? 'bg-danger-bg text-danger' : c >= '400' ? 'bg-amber-bg text-amber' : 'bg-ok-bg text-ok')}>
          {c}
        </span>
      ))}
    </span>
  );
}

// Last step for every source: what the analysis built from all stored rows.
export function ApplyResult({ result }: { result: { inventory: InputsLatest<LogInventory>; flow: InputsLatest<LogFlow> }; rows?: number }) {
  const t = useT();
  const apis = result.inventory.payload?.['sade.apis'] ?? [];
  const flow = result.flow.payload;
  const own = (flow?.['sade.calls'] ?? []).filter(c => c.from !== 'clients');
  const distinct = (type: string) => new Set(own.filter(c => c.to_type === type).map(c => c.to)).size;
  const top = [...apis].sort((a, b) => b['sade.calls'] - a['sade.calls']).slice(0, 10);
  return (
    <>
      <h3 className="text-[15px] font-semibold">{t('Results')}</h3>
      <Tiles items={[['APIs', apis.length], ['Services', flow?.['sade.services'].length ?? 0], ['Databases', distinct('database')], ['External hosts', distinct('external')]]} />
      <h3 className="text-[15px] font-semibold">
        {t('APIs found')}
        <span className="ml-2 text-[14px] font-normal text-muted-foreground">{t('Top {n} of {total} by calls', { n: top.length, total: apis.length })}</span>
      </h3>
      {top.length ? (
        <div className="overflow-x-auto rounded-md border border-line">
          <table className="w-full text-[14.5px]">
            <thead>
              <tr className="border-b border-line text-left text-[13.5px] text-muted-foreground">
                <th className="px-3 py-2 font-normal">{t('Service')}</th>
                <th className="px-3 py-2 font-normal">{t('Method')}</th>
                <th className="px-3 py-2 font-normal">{t('Path')}</th>
                <th className="px-3 py-2 text-right font-normal">{t('Calls')}</th>
                <th className="px-3 py-2 font-normal">{t('Status')}</th>
              </tr>
            </thead>
            <tbody>
              {top.map(a => (
                <tr key={a['sade.api_key']}>
                  <td className="px-3 py-2">{a['sade.service']}</td>
                  <td className="px-3 py-2"><Method method={a['http.request.method']} /></td>
                  <td className="px-3 py-2 font-mono text-[14px]">{a['sade.path_template']}</td>
                  <td className="px-3 py-2 text-right tabular-nums">{a['sade.calls'].toLocaleString('en-US')}</td>
                  <td className="px-3 py-2"><StatusCodes counts={a['sade.status_counts']} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <p className="text-muted-foreground">{t('No APIs found. Map service.name, http.request.method and url.path, then send again.')}</p>
      )}
      <Actions>
        <Button variant="outline" asChild><Link to="/flows">{t('Open Flows')}</Link></Button>
        <Button asChild><Link to="/inventory">{t('Open Inventory')}</Link></Button>
      </Actions>
    </>
  );
}

// Why a live source needs a look (backend logs.stream_health reason codes).
export function healthReason(h: StreamHealth | undefined, t: T): string | null {
  if (!h || h.status !== 'check') return null;
  if (h.reason === 'vector_down') return t('Vector is not running, so nothing is collected.');
  if (h.reason === 'kafka_error') return `${t('Kafka did not answer the collection check.')}${h.error ? ` ${t(h.error)}` : ''}`;
  if (h.reason === 'kafka_stuck') return t('{n} messages are waiting, but nothing was stored for {m} minutes.', { n: (h.lag ?? 0).toLocaleString('en-US'), m: h.quiet_minutes ?? 0 });
  if (h.reason === 'syslog_quiet') return t('Nothing was stored for {m} minutes. Check that the senders still send.', { m: h.quiet_minutes ?? 0 });
  return null;
}
