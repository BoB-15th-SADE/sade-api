import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { apiGet, request } from '../../api/client';
import { Button } from '../../components/ui/button';
import { getCatalog } from './api';
import { useRedWords } from './words';

type Template = { id: string; name: string; category: string; kind: 'passive' | 'path_probe';
  executable: boolean; reason: string | null; requests: number };
type Check = { path: string; status_code: number | null; outcome: 'fail' | 'pass' | 'inconclusive' };
type Run = { id: string; template_id: string; template_name: string; service: string; path: string;
  verdict: 'fail' | 'pass' | 'inconclusive' | 'not_applicable'; observation: string;
  requests: Check[]; checked: number };
const historyKey = ['akto-dast-runs'];

export function AktoDastPanel() {
  const words = useRedWords();
  const client = useQueryClient();
  const templates = useQuery({ queryKey: ['akto-dast-templates'], queryFn: ({ signal }) =>
    apiGet<{ templates: Template[] }>('/red-checks/akto/catalog', undefined, signal) });
  const environments = useQuery({ queryKey: ['red-check-catalog'], queryFn: ({ signal }) => getCatalog(signal) });
  const history = useQuery({ queryKey: historyKey, queryFn: ({ signal }) =>
    apiGet<{ items: Run[] }>('/red-checks/akto/runs', { limit: 15 }, signal) });
  const [templateId, setTemplateId] = useState('');
  const [environmentId, setEnvironmentId] = useState('');
  const [apiId, setApiId] = useState('');
  const [roleId, setRoleId] = useState('');
  const [result, setResult] = useState<Run | null>(null);
  const mutation = useMutation({
    mutationFn: async (selection: { environment_id: string; api_id: string; role_id: string; template_id: string }) =>
      (await request<Run>('POST', '/red-checks/akto/runs', {
        body: { ...selection, request_id: crypto.randomUUID() },
      })).data,
    retry: false,
    onSuccess(run) { setResult(run); void client.invalidateQueries({ queryKey: historyKey }); },
  });
  const active = templates.data?.templates.filter(item => item.executable) ?? [];
  const categories = [...new Set(active.map(item => item.category))];
  const template = active.find(item => item.id === templateId);
  const environment = environments.data?.environments.find(item => item.id === environmentId)
    ?? environments.data?.environments[0];
  const api = environment?.apis.find(item => item.id === apiId) ?? environment?.apis[0];
  const roles = api?.scenarios.flatMap(scenario => scenario.roles)
    .filter((role, index, all) => all.findIndex(item => item.id === role.id) === index) ?? [];
  const role = roles.find(item => item.id === roleId) ?? roles[0];
  const selectClass = 'h-10 rounded-md border border-input bg-background px-2';

  return <div className="space-y-4">
    <section className="space-y-4 rounded-lg border border-line bg-card p-5">
      <div><h2 className="font-semibold">{words('Akto DAST 실행', 'Run Akto DAST')}</h2>
        <p className="mt-1 text-sm text-muted-foreground">{words(
          '내장된 Akto YAML 중 실행 가능한 항목을 등록된 로컬 QA 서비스에서 검사합니다. 응답 본문과 인증 정보는 저장하지 않습니다.',
          'Run supported bundled Akto YAML against registered local QA services. Bodies and credentials are not stored.')}</p></div>
      {(templates.isPending || environments.isPending) && <p role="status">{words('테스트 목록을 불러오는 중…', 'Loading tests…')}</p>}
      {(templates.isError || environments.isError) && <p role="alert">{words('테스트 목록을 불러오지 못했습니다.', 'Could not load tests.')}</p>}
      {templates.data && environments.data && <>
        <p className="text-sm text-muted-foreground">{active.length} / {templates.data.templates.length} {words('개 템플릿 실행 가능', 'templates executable')}</p>
        <div className="grid gap-3 sm:grid-cols-2">
          <label className="grid gap-1 text-sm">{words('QA 환경', 'QA environment')}
            <select className={selectClass} value={environment?.id ?? ''} onChange={event => {
              setEnvironmentId(event.target.value); setApiId(''); setRoleId(''); setResult(null); }}>
              {environments.data.environments.map(item => <option key={item.id} value={item.id}>{item.label_en}</option>)}
            </select></label>
          <label className="grid gap-1 text-sm">{words('대상 API', 'Target API')}
            <select className={selectClass} value={api?.id ?? ''} onChange={event => {
              setApiId(event.target.value); setRoleId(''); setResult(null); }}>
              {environment?.apis.map(item => <option key={item.id} value={item.id}>{item.method} {item.path}</option>)}
            </select></label>
          <label className="grid gap-1 text-sm">{words('테스트 계정', 'Test role')}
            <select className={selectClass} value={role?.id ?? ''} onChange={event => {
              setRoleId(event.target.value); setResult(null); }}>
              {roles.map(item => <option key={item.id} value={item.id}>{item.label_en}</option>)}
            </select></label>
          <label className="grid gap-1 text-sm">{words('Akto 템플릿', 'Akto template')}
            <select className={selectClass} value={templateId} onChange={event => {
              setTemplateId(event.target.value); setResult(null); }}>
              <option value="">{words('템플릿 선택', 'Choose a template')}</option>
              {categories.map(category =>
                <optgroup key={category} label={category}>{active.filter(item => item.category === category).map(item =>
                  <option key={item.id} value={item.id}>{item.name}</option>)}</optgroup>)}
            </select></label>
        </div>
        {template && <p className="text-sm text-muted-foreground">{words('예상 최대 요청 수:', 'Up to')} {template.requests + 1}</p>}
        <Button disabled={!template || !environment || !api || !role || mutation.isPending} onClick={() => {
          if (template && environment && api && role) mutation.mutate({ template_id: template.id,
            environment_id: environment.id, api_id: api.id, role_id: role.id }); }}>
          {mutation.isPending ? words('검사 중…', 'Running…') : words('선택한 테스트 실행', 'Run selected test')}
        </Button>
        {mutation.isError && <p role="alert" className="text-sm text-danger">{mutation.error.message}</p>}
      </>}
    </section>
    {result && <section className="rounded-lg border border-line bg-card p-5" aria-live="polite">
      <h3 className="font-semibold">{result.template_name}: {result.verdict}</h3>
      <p className="mt-1 text-sm">{result.observation}</p>
      <p className="mt-1 text-xs text-muted-foreground">{result.checked} {words('개 요청 실행', 'requests made')}</p>
      <ul className="mt-3 divide-y divide-line text-sm">{result.requests.map((check, index) =>
        <li key={`${check.path}-${index}`} className="flex flex-wrap gap-2 py-2">
          <span className="break-all font-mono">GET {check.path}</span><span>{check.status_code ?? '—'} · {check.outcome}</span>
        </li>)}</ul>
    </section>}
    <section className="rounded-lg border border-line bg-card p-5">
      <h3 className="font-semibold">{words('최근 Akto 실행', 'Recent Akto runs')}</h3>
      {history.isError && <p role="alert" className="text-sm">{words('기록을 불러오지 못했습니다.', 'Could not load run history.')}</p>}
      {history.data?.items.length === 0 && <p className="mt-2 text-sm">{words('기록이 없습니다.', 'No runs yet.')}</p>}
      <ul className="mt-2 divide-y divide-line text-sm">{history.data?.items.map(run =>
        <li key={run.id} className="flex flex-wrap justify-between gap-2 py-2">
          <span>{run.template_name} · {run.service} {run.path}</span><span>{run.verdict}</span>
        </li>)}</ul>
    </section>
  </div>;
}
