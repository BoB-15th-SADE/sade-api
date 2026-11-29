// "Configure test": pick the checks and the QA address, then run them on the APIs picked in the inventory (or every
// API the inventory's filters list). Categories on the left, their checks on the right, as in Akto.
import { useMemo, useState } from 'react';
import { Dialog } from 'radix-ui';
import { Check as CheckIcon, Search, X } from 'lucide-react';
import { useApiPage } from '../../api/hooks';
import type { ApiListQuery, DastTestRun } from '../../api/types';
import { ErrorState } from '../../components/states';
import { useT } from '../../i18n/i18n';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { cn } from '@/lib/utils';
import { categoryCode, useDastChecks, useDastOrigins, useStartDastTest } from './api';

// The inventory query as GET /apis takes it: lists as comma strings.
function filtersOf(query: ApiListQuery): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(query)) {
    if (k === 'sort' || k === 'limit' || v === undefined || v === null) continue;
    const text = Array.isArray(v) ? v.join(',') : String(v);
    if (text) out[k] = text;
  }
  return out;
}

export function ConfigureTest({ runId, apiRefs, query, onClose, onStarted }: {
  runId: string; apiRefs: string[] | null; query: ApiListQuery; onClose: () => void; onStarted: (run: DastTestRun) => void;
}) {
  const t = useT();
  const checks = useDastChecks();
  const origins = useDastOrigins();
  const listed = useApiPage(runId, query, 1, 1);
  const start = useStartDastTest();
  const all = useMemo(() => checks.data ?? [], [checks.data]);
  const categories = useMemo(() => [...new Set(all.map(c => c.category))], [all]);
  const [picked, setPicked] = useState<Set<string> | null>(null);
  const on = picked ?? new Set(all.map(c => c.id));
  const [active, setActive] = useState<string | null>(null);
  const shown = active ?? categories[0] ?? null;
  const [search, setSearch] = useState('');
  const [origin, setOrigin] = useState('');
  const [name, setName] = useState<string | null>(null);
  const endpoints = apiRefs ? apiRefs.length : listed.data?.total;
  const pickedCodes = categories.filter(c => all.some(x => x.category === c && on.has(x.id))).map(categoryCode);
  const defaultName = [apiRefs ? `${apiRefs.length}_apis` : 'inventory', ...pickedCodes].join('_');

  const set = (ids: string[], value: boolean) => {
    const next = new Set(on);
    for (const id of ids) if (value) next.add(id); else next.delete(id);
    setPicked(next);
  };
  const inShown = all.filter(c => c.category === shown && (!search || c.name.toLowerCase().includes(search.toLowerCase())));
  const run = () => start.mutate({
    run_id: runId, name: (name ?? defaultName).trim() || defaultName, check_ids: all.filter(c => on.has(c.id)).map(c => c.id),
    ...(apiRefs ? { api_refs: apiRefs } : { filters: filtersOf(query) }), ...(origin ? { origin } : {}),
  }, { onSuccess: onStarted });

  return <Dialog.Root open onOpenChange={open => { if (!open) onClose(); }}>
    <Dialog.Portal>
      <Dialog.Overlay className="fixed inset-0 z-50 bg-black/40" />
      <Dialog.Content aria-describedby={undefined}
        className="fixed top-1/2 left-1/2 z-50 flex max-h-[92vh] w-[min(1040px,96vw)] -translate-x-1/2 -translate-y-1/2 flex-col rounded-xl border bg-card shadow-xl">
        <header className="flex items-center justify-between border-b border-line px-6 py-4">
          <Dialog.Title className="text-lg font-semibold">{t('Configure test')}</Dialog.Title>
          <Dialog.Close asChild><Button variant="ghost" size="icon" aria-label={t('Close')}><X /></Button></Dialog.Close>
        </header>
        <div className="flex min-h-0 flex-col gap-4 overflow-auto px-6 py-4">
          <label className="flex items-center gap-3 text-sm font-medium">{t('Name')}
            <Input value={name ?? defaultName} onChange={e => setName(e.target.value)} className="max-w-xl flex-1 font-mono" />
          </label>
          <div className="grid min-h-[320px] grid-cols-[minmax(0,1fr)_minmax(0,1fr)] rounded-lg border border-line">
            <div className="flex flex-col border-r border-line">
              <h3 className="m-0 border-b border-line px-4 py-3 text-sm font-semibold">{t('Test categories')}</h3>
              {checks.isError ? <ErrorState error={checks.error} what="DAST checks" onRetry={() => void checks.refetch()} flush />
                : <ul className="m-0 max-h-[360px] list-none overflow-auto p-0">{categories.map(c => {
                  const ids = all.filter(x => x.category === c).map(x => x.id);
                  const n = ids.filter(id => on.has(id)).length;
                  return <li key={c} className={cn('flex items-center border-b border-line last:border-b-0', c === shown && 'bg-sel')}>
                    <button type="button" onClick={() => setActive(c)} className="min-w-0 flex-1 px-4 py-2.5 text-left">
                      <div className={cn('text-[14px] font-medium', c === shown && 'text-primary-text')}>{c}</div>
                      <div className="text-xs text-muted-foreground">{t('{n} out of {m} selected', { n, m: ids.length })}</div>
                    </button>
                    <button type="button" aria-label={t('Select all in {name}', { name: c })} aria-pressed={n === ids.length}
                      onClick={() => set(ids, n !== ids.length)} className="px-4 py-2.5 text-muted-foreground hover:text-foreground">
                      <CheckIcon className={cn('size-4', n === ids.length ? 'opacity-100' : 'opacity-25')} />
                    </button>
                  </li>;
                })}</ul>}
            </div>
            <div className="flex flex-col">
              <div className="flex items-center gap-3 border-b border-line px-4 py-2">
                <input type="checkbox" aria-label={t('Select all tests')} checked={inShown.length > 0 && inShown.every(c => on.has(c.id))}
                  onChange={e => set(inShown.map(c => c.id), e.target.checked)} />
                <span className="text-sm font-semibold">{t('Tests')}</span>
                <span className="relative ms-auto">
                  <Search className="pointer-events-none absolute top-1/2 left-2 size-3.5 -translate-y-1/2 text-faint" />
                  <Input type="search" value={search} onChange={e => setSearch(e.target.value)} aria-label={t('Search tests')} className="h-8 w-44 pl-7 text-sm" />
                </span>
              </div>
              <ul className="m-0 max-h-[360px] list-none overflow-auto p-0">{inShown.map(c => <li key={c.id}>
                <label className="flex items-start gap-3 px-4 py-2 text-[14px] hover:bg-hover">
                  <input type="checkbox" className="mt-1" checked={on.has(c.id)} onChange={e => set([c.id], e.target.checked)} />{c.name}
                </label>
              </li>)}</ul>
            </div>
          </div>
          <div className="grid gap-4 sm:grid-cols-3">
            <label className="flex flex-col gap-1.5 text-sm">{t('Target')}
              <select value={origin} onChange={e => setOrigin(e.target.value)} className="h-9 rounded-md border border-input bg-background px-2 text-sm">
                <option value="">{t('By API host')}</option>
                {(origins.data?.origins ?? []).map(o => <option key={o} value={o}>{o}</option>)}
              </select>
            </label>
            <div className="flex flex-col gap-1.5 text-sm">{t('Test role')}
              <span className="flex h-9 items-center rounded-md border border-input bg-sunk px-2 text-muted-foreground">
                {t(origins.data?.authorization ? 'QA account' : 'No test role')}</span>
            </div>
            <div className="flex flex-col gap-1.5 text-sm">{t('Endpoints')}
              <span className="flex h-9 items-center rounded-md border border-input bg-sunk px-2 tabular-nums">{endpoints ?? '—'}</span>
            </div>
          </div>
          {start.isError && <ErrorState error={start.error} what="test run" flush />}
        </div>
        <footer className="flex items-center justify-end gap-3 border-t border-line px-6 py-3">
          <span className="me-auto text-sm text-muted-foreground tabular-nums">{t('{n} tests selected', { n: on.size })}</span>
          <Dialog.Close asChild><Button variant="outline">{t('Cancel')}</Button></Dialog.Close>
          <Button onClick={run} disabled={start.isPending || on.size === 0 || !endpoints}>{t(start.isPending ? 'Starting…' : 'Run once now')}</Button>
        </footer>
      </Dialog.Content>
    </Dialog.Portal>
  </Dialog.Root>;
}
