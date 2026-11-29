// Test results: every DAST test run, and one run's issues (backend services/dast_batch).
import { useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router';
import { ChevronDown, ChevronRight, Clock } from 'lucide-react';
import type { DastFinding, DastTestRun } from '../../api/types';
import { Icon } from '../../components/Icon';
import { Empty, ErrorState, Loading } from '../../components/states';
import { useT } from '../../i18n/i18n';
import { PageHead } from '../../layout/Shell';
import { Button } from '@/components/ui/button';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { cn } from '@/lib/utils';
import { useDastTest, useDastTests } from './api';

const SEVERITY: Record<string, string> = {
  CRITICAL: 'bg-red-100 text-red-800 dark:bg-red-950 dark:text-red-200',
  HIGH: 'bg-orange-100 text-orange-800 dark:bg-orange-950 dark:text-orange-200',
  MEDIUM: 'bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-200',
  LOW: 'bg-sky-100 text-sky-800 dark:bg-sky-950 dark:text-sky-200',
  INFO: 'bg-muted text-muted-foreground',
};
const SEVERITY_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
const when = (iso: string) => new Date(iso).toLocaleString();

function Status({ run }: { run: DastTestRun }) {
  const t = useT();
  if (run.state === 'running') return <span className="inline-flex items-center gap-1.5"><Clock className="size-3.5 text-muted-foreground" />
    {t('Running {done}/{total}', { done: run.done, total: run.endpoints })}</span>;
  return <span className={run.state === 'interrupted' ? 'text-danger' : undefined}>{t(run.state === 'done' ? 'Done' : 'Stopped')}</span>;
}

function Runs() {
  const t = useT();
  const navigate = useNavigate();
  const tests = useDastTests();
  if (tests.isPending) return <Loading />;
  if (tests.isError) return <ErrorState error={tests.error} what="test runs" onRetry={() => void tests.refetch()} />;
  const items = tests.data.items;
  return <>
    <section className="rounded-lg border border-line bg-card px-6 py-4">
      <p className="m-0 text-xs text-muted-foreground">{t('Vulnerabilities')}</p>
      <p className="m-0 mt-1 text-[16px] font-semibold">{t('Found {n} vulnerabilities in total', { n: tests.data.issues })}</p>
    </section>
    <section className="rounded-lg border border-line bg-card">
      {items.length === 0 ? <Empty title="No Test Runs">
        <Button asChild><Link to="/inventory?test=all">{t('Run test')}</Link></Button>
      </Empty> : <Table>
        <TableHeader><TableRow>
          <TableHead className="text-left">{t('Test run name')}</TableHead>
          <TableHead>{t('Number of tests')}</TableHead>
          <TableHead>{t('Status')}</TableHead>
          <TableHead>{t('Issues')}</TableHead>
          <TableHead>{t('Total endpoints')}</TableHead>
          <TableHead>{t('Started')}</TableHead>
        </TableRow></TableHeader>
        <TableBody>{items.map(r => <TableRow key={r.id} className="cursor-pointer" onClick={() => navigate('/dast/' + r.id)}>
          <TableCell className="max-w-[420px] truncate text-left font-medium">
            <Link to={'/dast/' + r.id} className="hover:underline" onClick={e => e.stopPropagation()}>{r.name}</Link></TableCell>
          <TableCell className="tabular-nums">{r.checks}</TableCell>
          <TableCell><Status run={r} /></TableCell>
          <TableCell className={cn('tabular-nums', r.issues > 0 && 'font-semibold text-danger')}>{r.issues || '—'}</TableCell>
          <TableCell className="tabular-nums">{r.endpoints}</TableCell>
          <TableCell className="text-muted-foreground tabular-nums">{when(r.created_at)}</TableCell>
        </TableRow>)}</TableBody>
      </Table>}
    </section>
  </>;
}

type Row = DastFinding & { api: string | null; key: string };

function IssueTable({ rows }: { rows: Row[] }) {
  const t = useT();
  return <Table>
    <TableHeader><TableRow>
      <TableHead>{t('Severity')}</TableHead>
      <TableHead className="text-left">{t('Test')}</TableHead>
      <TableHead className="text-left">{t('Endpoint')}</TableHead>
      <TableHead>{t('Response')}</TableHead>
    </TableRow></TableHeader>
    <TableBody>{rows.map(r => <TableRow key={r.key}>
      <TableCell><span className={cn('rounded px-1.5 py-0.5 text-xs font-semibold', SEVERITY[r.severity ?? 'INFO'])}>{r.severity ?? 'INFO'}</span></TableCell>
      <TableCell className="text-left"><div>{r.name}</div>
        {r.note && <div className="text-xs text-muted-foreground">{r.note}</div>}</TableCell>
      <TableCell className="text-left font-mono text-[13px]">{(r.requests ?? []).map(q => q.path).join(', ') || r.api}</TableCell>
      <TableCell className="tabular-nums">{(r.requests ?? []).map(q => q.status_code ?? '—').join(', ')}</TableCell>
    </TableRow>)}</TableBody>
  </Table>;
}

function Run({ id }: { id: string }) {
  const t = useT();
  const test = useDastTest(id);
  const [unclear, setUnclear] = useState(false);
  const back = <Button variant="outline" size="icon" asChild><Link to="/dast" aria-label={t('Back to test results')}><Icon name="back" /></Link></Button>;
  if (test.isPending) return <><PageHead title={t('Test results')} back={back} /><Loading /></>;
  if (test.isError) return <><PageHead title={t('Test results')} back={back} /><ErrorState error={test.error} what="test run" onRetry={() => void test.refetch()} /></>;
  const run = test.data;
  const rows: Row[] = [
    ...(run.host_findings ?? []).map(f => ({ ...f, api: null, key: 'host:' + f.check_id })),
    ...(run.apis ?? []).flatMap(a => a.findings.map(f => ({ ...f, api: `GET ${a.path}`, key: a.api_ref + f.check_id }))),
  ].sort((a, b) => SEVERITY_ORDER.indexOf(a.severity ?? 'INFO') - SEVERITY_ORDER.indexOf(b.severity ?? 'INFO'));
  const issues = rows.filter(r => r.verdict === 'fail');
  const open = rows.filter(r => r.verdict === 'inconclusive');
  const stats: [string, string | number][] = [
    ['Status', ''], ['Issues', run.issues], ['Endpoints', run.endpoints], ['Tests', run.checks], ['Requests', run.requests],
  ];
  return <>
    <PageHead title={run.name} back={back} sub={<span className="font-mono">{run.origin}</span>} />
    <dl className="m-0 grid grid-cols-2 divide-x divide-line rounded-lg border border-line bg-card sm:grid-cols-5">
      {stats.map(([label, value]) => <div key={label} className="px-5 py-3">
        <dt className="text-xs text-muted-foreground">{t(label)}</dt>
        <dd className={cn('m-0 mt-1 text-[18px] font-semibold tabular-nums', label === 'Issues' && run.issues > 0 && 'text-danger')}>
          {label === 'Status' ? <span className="text-[15px]"><Status run={run} /></span> : value}</dd>
      </div>)}
    </dl>
    <section className="rounded-lg border border-line bg-card">
      <h2 className="m-0 border-b border-line px-5 py-3 text-[15px] font-semibold">{t('Issues')} <span className="font-normal text-muted-foreground tabular-nums">{issues.length}</span></h2>
      {issues.length ? <IssueTable rows={issues} /> : <Empty title={run.state === 'running' ? 'Testing…' : 'No Issues Found'} />}
    </section>
    {open.length > 0 && <section className="rounded-lg border border-line bg-card">
      <button type="button" aria-expanded={unclear} onClick={() => setUnclear(!unclear)}
        className="flex w-full items-center gap-2 px-5 py-3 text-left text-[15px] font-semibold">
        {unclear ? <ChevronDown className="size-4" /> : <ChevronRight className="size-4" />}{t('Could not judge')}
        <span className="font-normal text-muted-foreground tabular-nums">{open.length}</span>
      </button>
      {unclear && <IssueTable rows={open} />}
    </section>}
  </>;
}

export function TestResultsPage() {
  const t = useT();
  const { id } = useParams();
  if (id) return <Run key={id} id={id} />;
  return <><PageHead title={t('Test results')} /><Runs /></>;
}
