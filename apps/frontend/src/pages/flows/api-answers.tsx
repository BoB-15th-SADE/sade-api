import type { ReactNode } from 'react';
import type { AccessScope, ApiDetail, ApiImpact } from '../../api/types';
import { SensitiveLabels } from '../../components/values';
import { useT } from '../../i18n/i18n';
import { cn } from '@/lib/utils';
import { groupTables } from '../../flow/api-view';

type T = ReturnType<typeof useT>;
type Step = ApiImpact['downstream'][number];

// The services of the longest call chain from this API, in call order: order → payment → ledger.
function longestChain(service: string, steps: readonly Step[]): string[] {
  const byKey = new Map(steps.map(s => [s.key, s]));
  const deepest = [...steps].sort((a, b) => b.depth - a.depth)[0];
  const chain: string[] = [];
  for (let s: Step | undefined = deepest; s; s = byKey.get(s.parent)) chain.unshift(s.node);
  return [service, ...chain].filter((name, i, all) => i === 0 || name !== all[i - 1]);
}

const unique = (values: readonly string[]) => [...new Set(values)].sort();

const ACCESS_SCOPE: Record<AccessScope, string> = {
  public: 'Public access scope.',
  partner: 'Partner access scope.',
  internal: 'Internal access scope.',
  unknown: 'Access scope is unconfirmed.',
};

export type Answer = { question: string; answer: string; labels?: string[]; tone: 'danger' | 'warn' | 'plain' };

// The four things a reviewer wants to know about one API, from its detail and its impact (GET /apis/{ref}/impact):
// where requests come from, how far they go, what data stores they reach, and what the API sends back.
export function apiAnswers(api: ApiDetail, impact: ApiImpact, t: T): Answer[] {
  const callers = unique(impact.upstream.flatMap(s => s.api_key ? [s.api_key] : []));
  const scope = api.access_scope ?? 'unknown';
  const observedClients = impact.upstream.some(s => s.parent === api.api_key && s.node_kind === 'clients' && s.evidence.observed);
  const inbound: Answer = {
    question: t('Where do requests come from?'),
    answer: [
      t(ACCESS_SCOPE[scope]),
      observedClients && t('Direct client calls were observed.'),
      callers.length > 0 && t('{n} upstream APIs identified.', { n: callers.length }),
    ].filter(Boolean).join(' '),
    tone: scope === 'unknown' ? 'warn' : 'plain',
  };

  const calls = unique(impact.downstream.flatMap(s => s.api_key ? [s.api_key] : []));
  const depth = Math.max(0, ...impact.downstream.map(s => s.depth));
  const reach: Answer = calls.length || impact.downstream.length
    ? { question: t('How far does it go?'), answer: t(depth === 1 ? '{n} APIs, up to 1 call away: {chain}' : '{n} APIs, up to {d} calls away: {chain}', { n: calls.length, d: depth, chain: longestChain(api.service, impact.downstream).join(' → ') }), tone: depth >= 2 ? 'warn' : 'plain' }
    : { question: t('How far does it go?'), answer: t('Calls no other API'), tone: 'plain' };

  const tables = groupTables(impact.tables, false);
  const unresolved = (impact.unresolved_databases ?? []).reduce((total, row) => total + row.count, 0);
  const written = tables.filter(x => x.operations.some(o => o === 'write' || o === 'read_write')).length;
  const tableLabels = unique(tables.flatMap(x => x.labels));
  const stores: Answer = tables.length || unresolved
    ? { question: t('What data does it reach?'), answer: [
        tables.length ? t('{n} DB tables, {w} written to', { n: tables.length, w: written }) : '',
        unresolved ? t('{n} unresolved code relationships', { n: unresolved }) : '',
      ].filter(Boolean).join(' / '), labels: tableLabels, tone: tableLabels.length ? 'danger' : written || unresolved ? 'warn' : 'plain' }
    : { question: t('What data does it reach?'), answer: t('No DB table found on its calls'), tone: 'plain' };

  const response = api.fields.filter(f => f.direction === 'response');
  const sensitive = response.filter(f => f.sensitive.labels.length > 0);
  const served: Answer = response.length
    ? { question: t('What does it send back?'), answer: t('{n} response fields, {s} sensitive', { n: response.length, s: sensitive.length }), labels: unique(sensitive.flatMap(f => f.sensitive.labels)), tone: sensitive.length ? 'danger' : 'plain' }
    : { question: t('What does it send back?'), answer: t('Response fields not known from code, specification or logs'), tone: 'plain' };

  return [inbound, reach, stores, served];
}

const TONE = { danger: 'bg-danger', warn: 'bg-amber', plain: 'bg-muted-foreground/40' } as const;

// Shown above the impact graph, so the answer comes before the picture.
export function ApiAnswers({ api, impact }: { api: ApiDetail; impact: ApiImpact }) {
  const t = useT();
  return <section aria-label={t('This API at a glance')} className="border-b border-line px-5 py-3">
    <dl className="m-0 grid gap-x-6 gap-y-2 @min-[900px]:grid-cols-2">
      {apiAnswers(api, impact, t).map(a => <Row key={a.question} answer={a}>
        {a.labels && a.labels.length > 0 && <SensitiveLabels labels={a.labels} />}
      </Row>)}
    </dl>
  </section>;
}

function Row({ answer, children }: { answer: Answer; children?: ReactNode }) {
  return <div className="flex min-w-0 gap-2.5">
    <span className={cn('mt-1.5 size-2 shrink-0 rounded-full', TONE[answer.tone])} aria-hidden />
    <div className="min-w-0">
      <dt className="text-[12px] text-muted-foreground">{answer.question}</dt>
      <dd className="m-0 flex flex-wrap items-center gap-1.5 text-[14px] [overflow-wrap:anywhere]">{answer.answer}{children}</dd>
    </div>
  </div>;
}
