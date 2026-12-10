import { useState } from 'react';
import { ChevronRight } from 'lucide-react';
import type { ApiImpact, ImpactStep } from '../../api/types';
import { Method } from '../../components/values';
import { useT } from '../../i18n/i18n';
import { PanelHead } from './panel';
import { groupTables, type TableGroup } from '../../flow/api-view';

type T = ReturnType<typeof useT>;
const KIND = { service: 'Internal service', clients: 'External clients', host: 'Request host', database: 'Data store', external: 'External service' } as const;
const OPERATION = { read: 'Reads', write: 'Writes', read_write: 'Reads and writes' } as const;

// One short source tag per connection: logs win over code, code over a guess.
function source(e: ImpactStep['evidence'], t: T) {
  if (e.observed) return t('Logs {n}', { n: e.count.toLocaleString('en-US') });
  if (e.code === 'resolved') return t('In source code');
  if (e.code === 'candidate') return t('Code (candidate)');
  return t('Guessed');
}

function Chips({ labels }: { labels: string[] }) {
  return <span className="flex flex-wrap gap-1">{labels.map(l => <span key={l} className="rounded bg-amber/15 px-1.5 py-0.5 text-[12px] leading-none text-amber">{l}</span>)}</span>;
}

// Steps depth-first, so a next step sits right under the step it continues.
function ordered<X extends { parent: string; key?: string }>(items: X[], root: string) {
  const out: { item: X; level: number }[] = [];
  const walk = (parent: string, level: number, seen: Set<string>) => {
    for (const item of items.filter(x => x.parent === parent)) {
      out.push({ item, level });
      if (item.key && !seen.has(item.key)) walk(item.key, level + 1, new Set(seen).add(item.key));
    }
  };
  walk(root, 0, new Set([root]));
  return out;
}

function Row({ level, name, sub, labels, tag }: { level: number; name: string; sub?: React.ReactNode; labels: string[]; tag: string }) {
  return <li className="border-t border-line py-2 first:border-t-0" style={{ paddingLeft: level * 16 }}>
    <div className="flex items-baseline gap-2">
      {level > 0 && <span className="text-muted-foreground" aria-hidden>└</span>}
      <span className="min-w-0 flex-1 font-medium [overflow-wrap:anywhere]">{name}</span>
      <span className="shrink-0 text-[12px] text-muted-foreground">{tag}</span>
    </div>
    {sub && <div className="mt-0.5 text-[13px] text-muted-foreground">{sub}</div>}
    {labels.length > 0 && <div className="mt-1"><Chips labels={labels} /></div>}
  </li>;
}

function step(s: ImpactStep, t: T) {
  return s.method && s.path ? <span className="flex items-baseline gap-1.5"><Method method={s.method} /><code className="text-[12px]">{s.path}</code></span> : t(KIND[s.node_kind]);
}

// The right-hand panel of the Flows API view in impact mode: what the graph shows, as a readable list.
export function ImpactSummary({ data, title, onClose, wide = false }: { data: ApiImpact; title: string; onClose?: () => void; wide?: boolean }) {
  const t = useT(), [extra, setExtra] = useState(false);
  const pending = data.unresolved_databases ?? [];
  const pendingHttp = data.unresolved_http_calls ?? [];
  const root = data.upstream.find(s => s.depth === 1)?.parent ?? data.downstream.find(s => s.depth === 1)?.parent ?? data.tables[0]?.parent ?? pending[0]?.parent ?? pendingHttp[0]?.parent ?? '';
  const name = (s: { node: string; node_kind: string }) => s.node_kind === 'clients' ? t(KIND.clients) : s.node;
  const grouped = groupTables(data.tables);
  const tables = (parent: string, level: number) => grouped.filter(x => x.parent === parent).map((x: TableGroup) =>
    <Row key={'t' + x.edge + (x.table ?? x.store)} level={level} name={x.table ?? x.store} sub={[x.store, ...x.operations.map(o => t(OPERATION[o]))].join(', ')} labels={x.labels} tag={source(x.evidence, t)} />);
  const unresolved = (parent: string, level: number) => pending.filter(row => row.parent === parent).map(row =>
    <Row key={'db-unresolved:' + parent} level={level} name={t('Unresolved database')}
      sub={t('{n} unresolved code relationships', { n: row.count })} labels={[]} tag={t('In source code')} />);
  const httpCalls = (parent: string, level: number) => pendingHttp.filter(row => row.parent === parent).flatMap(row =>
    row.evidence.map((e, index) => <Row key={`http:${parent}:${index}`} level={level}
      name={[e.library, e.http_method, e.http_path].filter(Boolean).join(' ') || 'HTTP'}
      sub={[t('HTTP destination unconfirmed'), ...[e, ...(e.related_locations ?? [])]
        .filter(loc => loc.file).map(loc => [loc.file, loc.line].filter(Boolean).join(':'))].join(', ')}
      labels={[]} tag={e.conditional_call ? t('Conditional call candidate')
        : e.after_response ? t('Runs after the response') : t('In source code')} />));
  const stats = [
    { label: 'Incoming paths', n: data.upstream.length },
    { label: 'Outgoing paths', n: data.downstream.length },
    { label: 'Data stores', n: groupTables(data.tables, false).length },
    { label: 'External services', n: data.external_count },
  ];
  const head = <>
    <div className="grid grid-cols-4 divide-x divide-line rounded-md border border-line">
      {stats.map(s => <div key={s.label} className="px-2 py-2 text-center"><p className="m-0 text-[17px] font-semibold tabular-nums">{s.n}</p><p className="m-0 text-[12px] text-muted-foreground">{t(s.label)}</p></div>)}
    </div>
    {data.sensitive.length > 0 && <div className="mt-3"><p className="m-0 mb-1 text-[13px] text-muted-foreground">{t('Sensitive data on these paths')}</p><Chips labels={data.sensitive} /></div>}
  </>;
  return <div className={wide ? 'grid border-t text-[14px] @container min-[1100px]:grid-cols-[minmax(240px,300px)_minmax(0,1fr)_minmax(0,1fr)] min-[1100px]:divide-x min-[1100px]:divide-line' : 'text-[14px]'}>
    {wide ? <div className="px-5 py-3"><p className="m-0 mb-2 text-[13px] text-muted-foreground">{t('Impact')}</p>{head}</div>
      : <><PanelHead kicker={t('Impact')} title={title} onClose={onClose} /><div className="mx-5">{head}</div></>}
    <section className={wide ? 'px-5 py-3' : 'mt-4 border-t px-5 py-3'}>
      <h4 className="m-0 mb-1 font-semibold">{t('Incoming paths')}</h4>
      {data.upstream.length ? <ul className="m-0 list-none p-0">{ordered(data.upstream, root).map(({ item: s, level }) =>
        <Row key={'u' + s.edge + s.key} level={level} name={name(s)} sub={step(s, t)} labels={s.response_labels} tag={source(s.evidence, t)} />)}</ul>
        : <p className="m-0 text-[13px] text-muted-foreground">{t('No caller found')}</p>}
    </section>
    <section className={wide ? 'px-5 py-3' : 'border-t px-5 py-3'}>
      <h4 className="m-0 mb-1 font-semibold">{t('Outgoing paths')}</h4>
      {data.downstream.length || data.tables.length || pending.length || pendingHttp.length ? <ul className="m-0 list-none p-0">
        {ordered(data.downstream, root).flatMap(({ item: s, level }) => [
          <Row key={'d' + s.edge + s.key} level={level} name={name(s)} sub={step(s, t)} labels={s.request_labels} tag={source(s.evidence, t)} />,
          ...tables(s.key, level + 1), ...unresolved(s.key, level + 1), ...httpCalls(s.key, level + 1)])}
        {tables(root, 0)}
        {unresolved(root, 0)}
        {httpCalls(root, 0)}
      </ul> : <p className="m-0 text-[13px] text-muted-foreground">{t('No call or data store found')}</p>}
    </section>
    {data.service_level.length > 0 && <section className={wide ? 'col-span-full border-t px-5 py-3' : 'border-t px-5 py-3'}>
      <button type="button" onClick={() => setExtra(!extra)} aria-expanded={extra} className="flex items-center gap-1 text-[13px] text-muted-foreground hover:text-foreground">
        <ChevronRight className={'size-3.5 transition-transform ' + (extra ? 'rotate-90' : '')} />{t('{n} service connections not traced to this API', { n: data.service_level.length })}</button>
      {extra && <>
        <p className="mt-1 mb-1 text-[13px] text-muted-foreground">{t('These connect the service, but the collected data does not show whether this API takes part.')}</p>
        <ul className="m-0 list-none p-0">{data.service_level.map(x =>
          <Row key={'s' + x.edge} level={0} name={x.node_kind === 'clients' ? t(KIND.clients) : x.node} sub={t(x.direction === 'in' ? 'In' : 'Out') + ', ' + t(KIND[x.node_kind])} labels={[]} tag={source(x.evidence, t)} />)}</ul>
      </>}
    </section>}
  </div>;
}
