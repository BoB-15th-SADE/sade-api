import { useMemo } from 'react';
import type { FlowEdge, FlowNode } from '../../api/types';
import { externalCalls } from '../../flow/external';
import { SOURCE_LABEL } from '../../components/values';
import { useT } from '../../i18n/i18n';
import { Icon } from '../../components/Icon';
import { Hint } from '../../components/values';
import { Button } from '@/components/ui/button';
import { PanelHead } from './panel';
import { PanelList } from './panel-list';

export function ExternalCalls({ parts }: { parts: readonly FlowEdge[] }) {
  const t = useT(), calls = externalCalls(parts);
  return <span className="tabular-nums">{!calls.observed ? t('Calls unknown') : calls.unknown
    ? t('{n} known calls; additional calls unknown', { n: calls.known.toLocaleString('en-US') })
    : t(calls.known === 1 ? '1 service call' : '{n} service calls', { n: calls.known.toLocaleString('en-US') })}</span>;
}

export function ExternalPanel({ members, nodes, edges, truncated, focused, labelOf, onPick, onClose }: {
  members: readonly FlowNode[]; nodes: readonly FlowNode[]; edges: readonly FlowEdge[];
  truncated: boolean; focused: boolean; labelOf: (id: string) => string;
  onPick: (id: string) => void; onClose: () => void;
}) {
  const t = useT();
  const rows = useMemo(() => {
    const byId = new Map(nodes.map(n => [n.id, n]));
    const memberIds = new Set(members.map(n => n.id));
    const incoming = new Map<string, FlowEdge[]>();
    for (const e of edges) for (const id of new Set([e.source, e.target])) {
      if (memberIds.has(id)) {
        const parts = incoming.get(id) ?? [];
        parts.push(e); incoming.set(id, parts);
      }
    }
    return members.map(node => {
      const parts = incoming.get(node.id) ?? [];
      const connections = new Map<string, { id: string; other: string; inbound: boolean; parts: FlowEdge[] }>();
      for (const e of parts) {
        const inbound = e.target === node.id, other = inbound ? e.source : e.target;
        if (other === node.id || !byId.has(other)) continue;
        const id = JSON.stringify([other, inbound]);
        const row = connections.get(id) ?? { id, other, inbound, parts: [] };
        row.parts.push(e); connections.set(id, row);
      }
      return { node, parts, connections: [...connections.values()].sort((a, b) => labelOf(a.other).localeCompare(labelOf(b.other)) || a.id.localeCompare(b.id)) };
    }).sort((a, b) => a.node.label.localeCompare(b.node.label) || a.node.id.localeCompare(b.node.id));
  }, [members, nodes, edges, labelOf]);
  const sourceText = (node: FlowNode) => (Object.keys(node.sources) as (keyof FlowNode['sources'])[])
    .filter(s => node.sources[s]).map(s => t(SOURCE_LABEL[s])).join(', ');
  return <>
    <PanelHead kicker={t('External destinations')} title={t('External')} onClose={onClose} />
    <div className="flex flex-col gap-2 px-5 pb-3">
      <p className="m-0 flex items-center gap-1">{t('{n} destinations in this graph', { n: members.length })}
        <Hint hint={`${t(focused ? 'Counts and search cover only the current explore graph.' : 'Counts and search cover only the current graph and layers.')} ${t('Connection counts describe service relationships, not API executions or confirmed transfers.')}`}>
          <span className="grid size-4 place-items-center text-faint"><Icon name="info" className="size-3.5" /></span>
        </Hint>
      </p>
      <p className="m-0 text-[13px] text-muted-foreground">{t('An internal service whose own logs are not collected can also appear here. Once its logs are collected, it shows as a service.')}</p>
      {truncated && <p role="status" className="m-0 text-[13px] text-amber">{t('This graph is truncated. More destinations and calls may exist outside this list.')}</p>}
    </div>
    <PanelList title="External destinations" items={rows} keyOf={r => r.node.id}
      searchText={r => `${r.node.label} ${sourceText(r.node)} ${r.connections.map(c => labelOf(c.other)).join(' ')}`}>
      {r => <section className="rounded-md border px-3 py-2.5" aria-label={r.node.label}>
        <div className="flex items-baseline justify-between gap-3">
          <Button size="sm" variant="link" className="h-auto justify-start whitespace-normal p-0 text-left font-medium [overflow-wrap:anywhere]" onClick={() => onPick(r.node.id)}>{r.node.label}</Button>
          <span className="flex-none text-[13px] text-muted-foreground"><ExternalCalls parts={r.parts} /></span>
        </div>
        {r.connections.length ? <ul className="m-0 mt-1 list-none p-0 text-[13px]" aria-label={t('Connections')}>
          {r.connections.map(c => <li key={c.id} className="flex flex-wrap items-baseline gap-x-1.5">
            <button type="button" className="text-left text-primary-text [overflow-wrap:anywhere] hover:underline" onClick={() => onPick(c.other)}>{labelOf(c.other)}</button>
            <span className="text-muted-foreground">{t(c.inbound ? 'Calls this destination' : 'Called by this destination')}</span>
          </li>)}
        </ul> : <p className="m-0 mt-1 text-[13px] text-muted-foreground">{t('No connected caller or target in this graph.')}</p>}
      </section>}
    </PanelList>
  </>;
}
