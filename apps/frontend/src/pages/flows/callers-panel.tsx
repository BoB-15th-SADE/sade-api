import { useMemo } from 'react';
import type { ViewNode } from '../../flow/view';
import { useT } from '../../i18n/i18n';
import { Button } from '@/components/ui/button';
import { PanelHead } from './panel';
import { PanelList } from './panel-list';

// The services every flow without a known caller starts from, and a way into each.
export function UnknownCallersPanel({ entries, labelOf, onExplore, onClose }: {
  entries: readonly ViewNode[]; labelOf: (id: string) => string;
  onExplore: (id: string) => void; onClose: () => void;
}) {
  const t = useT();
  const rows = useMemo(() => [...entries].sort((a, b) => Number(b.sensitive) - Number(a.sensitive) || labelOf(a.id).localeCompare(labelOf(b.id))),
    [entries, labelOf]);
  return <>
    <PanelHead kicker={t('Callers')} title={t('Unknown callers ({n})', { n: entries.length })} onClose={onClose} />
    <div className="px-5 pb-3">
      <p className="m-0 text-[13px] text-muted-foreground">{t('Logs, gateway routes and code show no caller for these services. Who calls them, and whether they are reached from outside, is not confirmed.')}</p>
    </div>
    <PanelList title="Unknown callers" items={rows} keyOf={r => r.id} searchText={r => labelOf(r.id)}>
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
