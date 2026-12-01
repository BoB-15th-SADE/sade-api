import { useMemo } from 'react';
import type { ViewNode } from '../../flow/view';
import { useT } from '../../i18n/i18n';
import { Button } from '@/components/ui/button';
import { PanelHead } from './panel';
import { PanelList } from './panel-list';

// The box of services with no line: who they are, a way into each, and a way to lay them all out.
export function IsolatedPanel({ members, labelOf, onExplore, onExpand, onClose }: {
  members: readonly ViewNode[]; labelOf: (id: string) => string;
  onExplore: (id: string) => void; onExpand: () => void; onClose: () => void;
}) {
  const t = useT();
  const rows = useMemo(() => [...members].sort((a, b) => Number(b.sensitive) - Number(a.sensitive) || labelOf(a.id).localeCompare(labelOf(b.id))),
    [members, labelOf]);
  return <>
    <PanelHead kicker={t('Services')} title={t('Unconnected services ({n})', { n: members.length })} onClose={onClose} />
    <div className="flex flex-col gap-2 px-5 pb-3">
      <p className="m-0 text-[13px] text-muted-foreground">{t('No line connects these services to another service, a database or an outside target. Code found no call from them, or they run on their own.')}</p>
      <Button size="sm" variant="outline" className="self-start" onClick={onExpand}>{t('Expand unconnected services')}</Button>
    </div>
    <PanelList title="Unconnected services" items={rows} keyOf={r => r.id} searchText={r => labelOf(r.id)}>
      {r => <div className="flex items-center justify-between gap-3 rounded-md border px-3 py-2">
        <span className="flex min-w-0 items-center gap-2">
          <span className="truncate font-medium" title={labelOf(r.id)}>{labelOf(r.id)}</span>
          {r.sensitive && <span className="flex-none rounded-sm bg-danger-bg px-1.5 text-[12px] text-danger">{t('Sensitive')}</span>}
        </span>
        <Button size="sm" variant="link" className="h-auto flex-none p-0" onClick={() => onExplore(r.id)}>{t('Explore Connections')}</Button>
      </div>}
    </PanelList>
  </>;
}
