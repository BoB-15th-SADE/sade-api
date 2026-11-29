import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { apiGet, request } from '../../api/client';
import { useRedWords } from './words';

export type AktoTemplate = { id: string; name: string; category: string; kind: 'passive' | 'path_probe';
  executable: boolean; reason: string | null; requests: number };
type Check = { path: string; status_code: number | null; outcome: 'fail' | 'pass' | 'inconclusive' };
export type AktoRun = { id: string; template_id: string; template_name: string; service: string; path: string;
  verdict: 'fail' | 'pass' | 'inconclusive' | 'not_applicable'; observation: string;
  requests: Check[]; checked: number };
const historyKey = ['akto-dast-runs'];

export function useAktoDast(enabled: boolean) {
  const client = useQueryClient();
  const [result, setResult] = useState<AktoRun | null>(null);
  const templates = useQuery({ queryKey: ['akto-dast-templates'], enabled,
    queryFn: ({ signal }) => apiGet<{ templates: AktoTemplate[] }>('/red-checks/akto/catalog', undefined, signal) });
  const mutation = useMutation({
    mutationFn: async (selection: { environment_id: string; api_id: string; role_id: string; template_id: string }) =>
      (await request<AktoRun>('POST', '/red-checks/akto/runs', {
        body: { ...selection, request_id: crypto.randomUUID() },
      })).data,
    retry: false,
    onSuccess(run) { setResult(run); void client.invalidateQueries({ queryKey: historyKey }); },
  });
  return { templates, mutation, result, clearResult: () => { setResult(null); mutation.reset(); } };
}

export function AktoRunSummary({ result }: { result: AktoRun }) {
  const words = useRedWords();
  return <section className="rounded-lg border border-line bg-card p-5" aria-live="polite">
    <h3 className="font-semibold">{result.template_name}: {result.verdict}</h3>
    <p className="mt-1 text-sm">{result.observation}</p>
    <p className="mt-1 text-xs text-muted-foreground">{result.checked} {words('개 요청 실행', 'requests made')}</p>
    <ul className="mt-3 divide-y divide-line text-sm">{result.requests.map((check, index) =>
      <li key={`${check.path}-${index}`} className="flex flex-wrap gap-2 py-2">
        <span className="break-all font-mono">GET {check.path}</span><span>{check.status_code ?? '?'} / {check.outcome}</span>
      </li>)}</ul>
  </section>;
}

export function AktoRunHistory() {
  const words = useRedWords();
  const history = useQuery({ queryKey: historyKey, queryFn: ({ signal }) =>
    apiGet<{ items: AktoRun[] }>('/red-checks/akto/runs', { limit: 15 }, signal) });
  return <section className="rounded-lg border border-line bg-card p-5">
    <h2 className="font-semibold">{words('최근 Akto 실행', 'Recent Akto runs')}</h2>
    {history.isPending && <p role="status" className="mt-2 text-sm">{words('실행 기록을 불러오는 중…', 'Loading run history…')}</p>}
    {history.isError && <p role="alert" className="mt-2 text-sm">{words('기록을 불러오지 못했습니다.', 'Could not load run history.')}</p>}
    {history.data?.items.length === 0 && <p className="mt-2 text-sm">{words('기록이 없습니다.', 'No runs yet.')}</p>}
    <ul className="mt-2 divide-y divide-line text-sm">{history.data?.items.map(run =>
      <li key={run.id} className="flex flex-wrap justify-between gap-2 py-2">
        <span>{run.template_name} / {run.service} {run.path}</span><span>{run.verdict}</span>
      </li>)}</ul>
  </section>;
}
