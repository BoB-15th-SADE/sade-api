// Spec vs code: services that have both an uploaded specification and one generated from code.
// The table counts operations by outcome; a row opens the operation-by-operation difference.
import { Fragment, useState, type ReactNode } from 'react';
import { useQueries } from '@tanstack/react-query';
import { AnimatePresence, motion } from 'motion/react';
import { ChevronRightIcon } from 'lucide-react';
import { apiGet } from '../../api/client';
import { useServices } from '../../api/hooks';
import type { Json, Specification } from '../../api/management';
import { usePolicyGet, type Settings } from '../../api/policy';
import { useRun } from '../../api/run';
import { Empty, ErrorState, Loading } from '../../components/states';
import { Hint } from '../../components/values';
import { useT } from '../../i18n/i18n';
import { Button } from '@/components/ui/button';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { cn } from '@/lib/utils';
import { Editor } from './shared';
import { diffSpecs, type FieldDiff, type OperationDiff, type SpecDiff } from './spec-diff';

export interface SpecPair { service: string; upload: Specification; generated: Specification }

export function specPairs(items: Specification[]): SpecPair[] {
  const generated = new Map(items.filter(i => i.source === 'generated').map(i => [i.service, i]));
  return items.filter(i => i.source === 'upload' && generated.has(i.service)).map(upload => ({ service: upload.service, upload, generated: generated.get(upload.service)! }));
}

const doc = (spec: Specification) => ({ queryKey: ['management', `/specs/${spec.spec_id}`, undefined], queryFn: ({ signal }: { signal: AbortSignal }) => apiGet<Json>(`/specs/${spec.spec_id}`, undefined, signal), staleTime: 60_000 });

const METHOD_TONE: Record<string, string> = { GET: 'text-ok', POST: 'text-primary-text', PUT: 'text-amber', PATCH: 'text-amber', DELETE: 'text-danger' };
function Endpoint({ op }: { op: Pick<OperationDiff, 'method' | 'path'> }) {
  return <span className="flex min-w-0 items-baseline gap-2 font-mono text-xs"><span className={cn('w-14 flex-none font-semibold', METHOD_TONE[op.method] ?? 'text-muted-foreground')}>{op.method}</span><span className="truncate" title={op.path}>{op.path}</span></span>;
}

const Count = ({ n, tone }: { n: number; tone?: string }) => <span className={cn('tabular-nums', n ? tone : 'text-faint')}>{n}</span>;

function ComparisonEmpty({ uploads, onOpenUpload }: { uploads: Specification[]; onOpenUpload: (item: Specification) => void }) {
  const t = useT(), { run } = useRun();
  const services = useServices(run.kind === 'ready' ? run.runId ?? '' : '');
  const settings = usePolicyGet<Settings>('/settings');
  const aliases = new Set(settings.data?.service_aliases?.map(rule => rule.alias) ?? []);
  const suggestions = settings.data ? uploads.filter(upload => !aliases.has(upload.service) &&
    services.data?.some(service => service.service === upload.service &&
      service.alias_suggestions?.some(suggestion => suggestion.spec_apis != null))) : [];
  return <Empty title="No services to compare" text="A service appears here when it has both an uploaded specification and one generated from code under the same service name.">
    {suggestions.length > 0 && <div className="grid gap-2 text-center">
      <p>{t('Suggested merges are available for uploaded specifications.')}</p>
      {suggestions.map(upload => <Button key={upload.spec_id} variant="outline" onClick={() => onOpenUpload(upload)}>
        {t('View merge suggestion for {service}', { service: upload.service })}
      </Button>)}
    </div>}
  </Empty>;
}

export function SpecComparison({ pairs, uploads, onOpenUpload }: { pairs: SpecPair[]; uploads: Specification[]; onOpenUpload: (item: Specification) => void }) {
  // The open row is kept by service name: the parent rebuilds the pairs on each list refresh, so object identity changes.
  const t = useT(), [open, setOpen] = useState<string | null>(null);
  const docs = useQueries({ queries: pairs.flatMap(p => [doc(p.upload), doc(p.generated)]) });
  if (!pairs.length) return <ComparisonEmpty uploads={uploads} onOpenUpload={onOpenUpload} />;
  if (docs.some(q => q.isLoading)) return <Loading />;
  const failed = docs.find(q => q.error);
  if (failed?.error) return <ErrorState error={failed.error} what="specifications" />;
  const rows = pairs.map((p, i) => ({ pair: p, diff: diffSpecs(docs[i * 2]!.data as Record<string, unknown>, docs[i * 2 + 1]!.data as Record<string, unknown>) }))
    .map(r => ({ ...r, open: r.diff.changed.length + r.diff.specOnly.length + r.diff.codeOnly.length }))
    .sort((a, b) => b.open - a.open || a.pair.service.localeCompare(b.pair.service));
  const openRow = open === null ? undefined : rows.find(r => r.pair.service === open);
  return <>
    <Table className="min-w-[760px] table-fixed"><TableHeader><TableRow>
      <TableHead>{t('Service')}</TableHead>
      {['Matching', 'Different', 'Spec only', 'Code only'].map(s => <TableHead key={s} className="w-28 text-center">{t(s)}</TableHead>)}
      {/* Different + Spec only + Code only: what to add to or fix in the spec (12-06 meeting). */}
      <TableHead className="w-28 text-center"><Hint hint={t('Different + Spec only + Code only: operations to add to or fix in the spec')}><span>{t('Total gaps')}</span></Hint></TableHead>
      <TableHead className="w-12" />
    </TableRow></TableHeader>
      <TableBody>{rows.map(({ pair, diff, open: n }, i) => <motion.tr key={pair.service} className={cn('cursor-pointer border-b border-line transition-colors hover:bg-hover', !n && 'text-muted-foreground')} onClick={() => setOpen(pair.service)} initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ duration: 0.18, delay: Math.min(i, 12) * 0.02 }}>
        <TableCell><button type="button" className="block max-w-full truncate text-left font-medium hover:underline" title={pair.service}>{pair.service}</button></TableCell>
        <TableCell className="text-center"><Count n={diff.matched.length} /></TableCell>
        <TableCell className="text-center"><Count n={diff.changed.length} tone="font-medium text-amber" /></TableCell>
        <TableCell className="text-center"><Count n={diff.specOnly.length} tone="font-medium text-danger" /></TableCell>
        <TableCell className="text-center"><Count n={diff.codeOnly.length} tone="font-medium text-primary-text" /></TableCell>
        <TableCell className="text-center"><Count n={n} tone="font-semibold text-foreground" /></TableCell>
        <TableCell><ChevronRightIcon aria-hidden className="size-4 text-faint" /></TableCell>
      </motion.tr>)}</TableBody></Table>
    {openRow && <DiffPanel pair={openRow.pair} diff={openRow.diff} onClose={() => setOpen(null)} />}
  </>;
}

const PART: Record<string, string> = { request: 'Request body', status: 'Status code' };
const partLabel = (t: (s: string) => string, part: string) => PART[part] ? t(PART[part]) : part.startsWith('response.') ? `${t('Response')} ${part.slice(9)}` : part.startsWith('parameter.') ? `${t('Parameter')} (${part.slice(10)})` : part;

function FieldLine({ d }: { d: FieldDiff }) {
  const t = useT();
  return <li className="grid grid-cols-[7rem_1rem_minmax(0,1fr)_auto] items-baseline gap-2 py-1 text-xs">
    <span className="truncate text-muted-foreground">{partLabel(t, d.part)}</span>
    <span aria-hidden className={cn('font-mono font-semibold', d.kind === 'spec-only' ? 'text-danger' : d.kind === 'code-only' ? 'text-primary-text' : 'text-amber')}>{d.kind === 'spec-only' ? '−' : d.kind === 'code-only' ? '+' : '~'}</span>
    <span className="truncate font-mono" title={d.name}>{d.name}</span>
    <span className="text-muted-foreground">{d.kind === 'changed' ? <><span className="font-mono">{d.spec}</span> → <span className="font-mono">{d.code}</span></> : <>{t(d.kind === 'spec-only' ? 'Spec only' : 'Code only')} <span className="font-mono">{d.spec ?? d.code}</span></>}</span>
  </li>;
}

function Changed({ op }: { op: OperationDiff }) {
  const t = useT(), [open, setOpen] = useState(false);
  return <li className="border-b border-line last:border-0">
    <button type="button" aria-expanded={open} className="flex w-full items-center gap-2 px-3 py-2 text-left hover:bg-hover" onClick={() => setOpen(o => !o)}>
      <ChevronRightIcon aria-hidden className={cn('size-3.5 flex-none text-faint transition-transform', open && 'rotate-90')} />
      <Endpoint op={op} /><span className="ml-auto flex-none text-xs tabular-nums text-amber">{t('{n} differences', { n: op.diffs.length })}</span>
    </button>
    <AnimatePresence initial={false}>{open && <motion.div className="overflow-hidden" initial={{ height: 0, opacity: 0 }} animate={{ height: 'auto', opacity: 1 }} exit={{ height: 0, opacity: 0 }} transition={{ duration: 0.18 }}>
      <ul className="px-3 pb-2 pl-9">{op.diffs.map((d, i) => <FieldLine key={i} d={d} />)}</ul>
      {op.unchecked.length > 0 && <p className="px-3 pb-2 pl-9 text-[12px] text-muted-foreground">{t('Not checked')}: <span className="font-mono">{op.unchecked.join(', ')}</span></p>}
    </motion.div>}</AnimatePresence>
  </li>;
}

function Group({ title, tone, ops, defaultOpen, children }: { title: string; tone: string; ops: OperationDiff[]; defaultOpen: boolean; children: (op: OperationDiff) => ReactNode }) {
  const t = useT(), [open, setOpen] = useState(defaultOpen);
  if (!ops.length) return null;
  return <section className="overflow-hidden rounded-lg border">
    <button type="button" aria-expanded={open} className="flex w-full items-center gap-2 bg-sunk/50 px-3 py-2 text-left text-sm font-medium hover:bg-hover" onClick={() => setOpen(o => !o)}>
      <ChevronRightIcon aria-hidden className={cn('size-4 text-faint transition-transform', open && 'rotate-90')} />
      <span aria-hidden className={cn('size-1.5 rounded-full', tone)} />{t(title)}<span className="tabular-nums text-muted-foreground">{ops.length}</span>
    </button>
    <AnimatePresence initial={false}>{open && <motion.ul className="overflow-hidden border-t" initial={{ height: 0, opacity: 0 }} animate={{ height: 'auto', opacity: 1 }} exit={{ height: 0, opacity: 0 }} transition={{ duration: 0.18 }}>{ops.map(op => <Fragment key={`${op.method} ${op.path}`}>{children(op)}</Fragment>)}</motion.ul>}</AnimatePresence>
  </section>;
}

function DiffPanel({ pair, diff, onClose }: { pair: SpecPair; diff: SpecDiff; onClose: () => void }) {
  const t = useT(), plain = (op: OperationDiff) => <li className="border-b border-line px-3 py-2 last:border-0"><Endpoint op={op} /></li>;
  const commit = pair.generated.repo?.commit;
  return <Editor title="Spec vs code" onClose={onClose}><div className="grid gap-3">
    <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
      <span className="text-base font-semibold">{pair.service}</span>
      <span className="text-xs text-muted-foreground">{t('Spec')} {pair.upload.info.version}<span className="mx-2 text-faint">vs</span>{t('Code')} {pair.generated.repo?.name ?? ''}{commit && <span className="ml-1 font-mono">{commit.slice(0, 7)}</span>}</span>
    </div>
    {diff.servers && <p className="rounded-md bg-sunk/60 px-3 py-2 text-xs text-muted-foreground">{t(diff.servers.joined ? 'Paths were compared with each document\'s server path ({spec} / {code}).' : 'Paths were compared without the server paths ({spec} / {code}).', { spec: diff.servers.spec || '/', code: diff.servers.code || '/' })}</p>}
    <Group title="Different" tone="bg-amber" ops={diff.changed} defaultOpen>{op => <Changed op={op} />}</Group>
    <Group title="Spec only" tone="bg-danger" ops={diff.specOnly} defaultOpen>{plain}</Group>
    <Group title="Code only" tone="bg-primary" ops={diff.codeOnly} defaultOpen>{plain}</Group>
    <Group title="Matching" tone="bg-ok" ops={diff.matched} defaultOpen={false}>{plain}</Group>
  </div></Editor>;
}
