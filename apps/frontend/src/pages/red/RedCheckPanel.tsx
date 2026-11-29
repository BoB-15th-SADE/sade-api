import { useId, useRef, useState, type ReactNode } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { BookOpen, ChevronRight, KeyRound, LoaderCircle, Play, ShieldUser } from 'lucide-react';
import { Button } from '../../components/ui/button';
import { detailKey, getCatalog, inventoryMatches, runCheck, runsKey, type Environment, type RedCheckTarget } from './api';
import { AktoRunSummary, useAktoDast } from './AktoDastPanel';
import { RedCatalog } from './RedCatalog';
import { useRedWords } from './words';

export type { RedCheckTarget } from './api';

export function Field({ label, value, onChange, children }: {
  label: string; value: string; onChange: (value: string) => void; children: ReactNode;
}) {
  return <label className="grid min-w-0 gap-1.5 text-sm font-medium">
    {label}
    <select value={value} onChange={e => onChange(e.target.value)}
      className="h-10 min-w-0 w-full truncate rounded-md border border-input bg-background px-2.5 text-sm font-normal text-foreground focus-visible:outline-2 focus-visible:outline-ring">
      {children}
    </select>
  </label>;
}

function CheckForm({ environments, target, onComplete, initialAkto, openResponse }: {
  environments: Environment[]; target: RedCheckTarget | null; onComplete: (id: string) => void;
  initialAkto: boolean; openResponse: (category?: string) => void;
}) {
  const words = useRedWords();
  const labelOf = (item: { label: string; label_en: string }) => words(item.label, item.label_en);
  const matches = target ? inventoryMatches(environments, target) : [];
  const initialEnv = matches[0]?.environment ?? environments[0];
  const initialApi = target ? (matches.length === 1 ? matches[0].api : undefined) : initialEnv?.apis[0];
  const [environmentId, setEnvironment] = useState(initialEnv?.id ?? '');
  const [apiId, setApi] = useState(initialApi?.id ?? '');
  const [scenarioId, setScenario] = useState(initialApi?.scenarios[0]?.id ?? '');
  const [roleId, setRole] = useState(initialApi?.scenarios[0]?.roles[0]?.id ?? '');
  const [aktoSelected, setAktoSelected] = useState(initialAkto);
  const [templateId, setTemplateId] = useState('');
  const [aktoRoleId, setAktoRoleId] = useState('');
  const akto = useAktoDast(true);
  const activeTemplates = akto.templates.data?.templates.filter(item => item.executable) ?? [];
  const selectedTemplate = activeTemplates.find(item => item.id === templateId);
  const categoryGroup = useId();
  const testGroup = useId();
  const client = useQueryClient();
  const sending = useRef(false);
  const mutation = useMutation({
    mutationFn: runCheck, retry: false,
    onSuccess(result) {
      client.setQueryData(detailKey(result.id), result);
      void client.invalidateQueries({ queryKey: runsKey });
    },
    onSettled() { sending.current = false; },
  });
  const environment = environments.find(item => item.id === environmentId);
  const api = environment?.apis.find(item => item.id === apiId);
  const scenario = api?.scenarios.find(item => item.id === scenarioId);
  const role = scenario?.roles.find(item => item.id === roleId);
  const aktoRoles = api?.scenarios.flatMap(item => item.roles)
    .filter((item, index, all) => all.findIndex(other => other.id === item.id) === index) ?? [];
  const aktoRole = aktoRoles.find(item => item.id === aktoRoleId) ?? aktoRoles[0];
  const previewRole = aktoSelected ? aktoRole : role;

  function chooseScenario(next?: NonNullable<typeof scenario>) {
    setScenario(next?.id ?? '');
    setRole(next?.roles[0]?.id ?? '');
    mutation.reset();
  }
  function chooseApi(next?: NonNullable<typeof api>) {
    setApi(next?.id ?? '');
    chooseScenario(next?.scenarios[0]);
    setAktoRoleId('');
    setTemplateId('');
    akto.clearResult();
  }
  function execute() {
    if (aktoSelected) {
      if (!environment || !api || !aktoRole || !selectedTemplate || akto.mutation.isPending) return;
      akto.mutation.mutate({ environment_id: environment.id, api_id: api.id,
        role_id: aktoRole.id, template_id: selectedTemplate.id });
      return;
    }
    if (sending.current || !environment || !api || !scenario || !role) return;
    sending.current = true;
    mutation.mutate({ environment_id: environment.id, api_id: api.id, scenario_id: scenario.id, role_id: role.id },
      { onSuccess: result => onComplete(result.id) });
  }
  if (!environment) return <p role="status">{words('등록된 테스트 환경이 없습니다.', 'No test environments have been registered.')}</p>;
  return <div className="@container min-w-0 space-y-5"><fieldset disabled={mutation.isPending || akto.mutation.isPending}>
    <div className="grid items-start gap-5 @[960px]:grid-cols-[minmax(0,1fr)_280px]">
      <div className="min-w-0 rounded-lg border border-line bg-card">
        <section className="space-y-4 border-b border-line p-4 sm:p-5">
          <h2 className="text-base font-semibold">{words('점검 대상', 'Test target')}</h2>
          {target && matches.length > 1 && !api && <div role="status" className="rounded-md border border-line bg-sunk p-3 text-sm">
            <p className="font-semibold">{words('이 API에 등록된 테스트 대상이 여러 개예요.', 'This API matches multiple registered test targets.')}</p>
            <p className="mt-1 break-all font-mono">{[target.service, target.method + ' ' + target.path].filter(Boolean).join(' / ')}</p>
            <p className="mt-1 text-muted-foreground">{words('사용할 테스트 환경과 API를 선택하세요.', 'Choose the registered environment and API to use.')}</p>
          </div>}
          <div className="grid gap-4 @[550px]:grid-cols-[minmax(0,0.9fr)_minmax(0,1.3fr)]">
            <Field label={words('테스트 환경', 'Test environment')} value={environment.id} onChange={id => { setEnvironment(id); chooseApi(); }}>
              {environments.map(item => <option key={item.id} value={item.id}>{labelOf(item)}</option>)}
            </Field>
            <Field label={words('테스트 API', 'Test API')} value={apiId} onChange={id => chooseApi(environment.apis.find(item => item.id === id))}>
              <option value="" disabled>{words('등록된 API 선택', 'Choose a registered API')}</option>
              {environment.apis.map(item => <option key={item.id} value={item.id}>{[item.service, item.method + ' ' + item.path].filter(Boolean).join(' / ')}</option>)}
            </Field>
          </div>
        </section>
        {api && <section id="red-check-selection" className="p-4 sm:p-5">
          <h2 className="mb-4 text-base font-semibold">{words('점검 항목', 'Test selection')}</h2>
          <div className="grid overflow-hidden rounded-md border border-line @[550px]:grid-cols-[minmax(0,0.8fr)_minmax(0,1.25fr)]">
              <fieldset className="min-w-0 border-b border-line @[550px]:border-e @[550px]:border-b-0">
                <legend className="sr-only">{words('카테고리', 'Categories')}</legend>
                <div aria-hidden="true" className="border-b border-line bg-sunk px-3.5 py-2 text-xs font-semibold text-muted-foreground">{words('카테고리', 'Categories')}</div>
                {[...new Set(api.scenarios.map(item => item.category))].map(category => {
                  const chosen = !aktoSelected && category === scenario?.category;
                  const Icon = category === 'authentication' ? KeyRound : ShieldUser;
                  const name = category === 'authentication' ? words('인증', 'Authentication') : words('인가', 'Authorization');
                  return <label key={category} className={'flex min-h-12 cursor-pointer items-center gap-2 border-s-2 px-3 text-sm focus-within:ring-2 focus-within:ring-inset focus-within:ring-ring ' +
                    (chosen ? 'border-danger bg-danger-bg/50 font-semibold' : 'border-transparent hover:bg-hover')}>
                    <input type="radio" name={categoryGroup} checked={chosen} onChange={() => {
                      setAktoSelected(false); chooseScenario(api.scenarios.find(item => item.category === category)); }} className="sr-only" />
                    <Icon className={chosen ? 'size-4 text-danger' : 'size-4 text-muted-foreground'} aria-hidden="true" />{name}
                    {chosen && <ChevronRight className="ms-auto size-4 text-muted-foreground" aria-hidden="true" />}
                  </label>;
                })}
                <label className={'flex min-h-12 cursor-pointer items-center gap-2 border-s-2 px-3 text-sm focus-within:ring-2 focus-within:ring-inset focus-within:ring-ring ' +
                  (aktoSelected ? 'border-danger bg-danger-bg/50 font-semibold' : 'border-transparent hover:bg-hover')}>
                  <input type="radio" name={categoryGroup} checked={aktoSelected} onChange={() => {
                    setAktoSelected(true); akto.clearResult(); }} className="sr-only" />
                  <BookOpen className={aktoSelected ? 'size-4 text-danger' : 'size-4 text-muted-foreground'} aria-hidden="true" />Akto DAST
                  {aktoSelected && <ChevronRight className="ms-auto size-4 text-muted-foreground" aria-hidden="true" />}
                </label>
              </fieldset>
              <fieldset className="min-w-0">
                <legend className="sr-only">{words('세부 테스트', 'Tests')}</legend>
                <div aria-hidden="true" className="border-b border-line bg-sunk px-3.5 py-2 text-xs font-semibold text-muted-foreground">{words('세부 테스트', 'Tests')}</div>
                {aktoSelected ? <div className="p-3.5">
                  {akto.templates.isPending && <p role="status" className="text-sm">{words('템플릿을 불러오는 중…', 'Loading templates…')}</p>}
                  {akto.templates.isError && <p role="alert" className="text-sm text-danger">{words('템플릿을 불러오지 못했습니다.', 'Could not load templates.')}</p>}
                  {akto.templates.data && <>
                    <p className="mb-3 text-xs text-muted-foreground">{activeTemplates.length} / {akto.templates.data.templates.length} {words('개 템플릿 실행 가능', 'templates executable')}</p>
                    <Field label={words('Akto 템플릿', 'Akto template')} value={templateId} onChange={id => {
                      setTemplateId(id); akto.clearResult(); }}>
                      <option value="">{words('템플릿 선택', 'Choose a template')}</option>
                      {[...new Set(activeTemplates.map(item => item.category))].map(category =>
                        <optgroup key={category} label={category}>{activeTemplates.filter(item => item.category === category).map(item =>
                          <option key={item.id} value={item.id}>{item.name}</option>)}</optgroup>)}
                    </Field>
                  </>}
                </div> : api.scenarios.filter(item => item.category === scenario?.category).map(item =>
                  <label key={item.id} className="flex min-h-12 cursor-pointer items-center gap-2.5 px-3.5 py-2 text-sm hover:bg-hover">
                    <input type="radio" checked={scenarioId === item.id} name={testGroup} onChange={() => chooseScenario(item)} className="accent-[var(--color-primary)]" />
                    {labelOf(item)}
                  </label>)}
              </fieldset>
            </div>
          {previewRole && <div className="mt-4 max-w-md">
            <Field label={words('테스트 역할', 'Test role')} value={aktoSelected ? aktoRole?.id ?? '' : roleId} onChange={id => {
              if (aktoSelected) { setAktoRoleId(id); akto.clearResult(); } else { setRole(id); mutation.reset(); } }}>
              {(aktoSelected ? aktoRoles : scenario?.roles ?? []).map(item => <option key={item.id} value={item.id}>{labelOf(item)}</option>)}
            </Field>
          </div>}
        </section>}
      </div>
      <aside className="min-w-0 rounded-lg border border-line bg-card p-4 sm:p-5">
        <h2 className="text-base font-semibold">{words('실행 미리보기', 'Run preview')}</h2>
        {api ? <div className="my-4 space-y-2 border-y border-line py-4 text-sm">
          <p className="break-all font-mono font-semibold">{api.method} {api.path}</p>
          <p className="text-muted-foreground">{[labelOf(environment), api.service].filter(Boolean).join(' / ')}</p>
          {previewRole && <p>{labelOf(previewRole)}</p>}
        </div> : <p className="my-4 text-sm text-muted-foreground">{words('대상 API를 선택하세요.', 'Choose a target API.')}</p>}
        {aktoSelected ? <div className="mb-5 text-sm text-muted-foreground">
          {selectedTemplate ? <p>{words('예상 최대 요청 수', 'Maximum requests')}: {selectedTemplate.requests + 1}</p> :
            <p>{words('실행할 Akto 템플릿을 선택하세요.', 'Choose an Akto template to run.')}</p>}
        </div> : role && <div className="mb-5"><p className="text-xs font-semibold text-muted-foreground">{words('기대 결과', 'Expected result')}</p>
          <p className="mt-1 text-sm">{words(role.expected, role.expected_en)}</p></div>}
        <Button type="button" onClick={execute} disabled={aktoSelected ? !aktoRole || !selectedTemplate || akto.mutation.isPending : !role || mutation.isPending}
          className="h-10 w-full bg-[#a52f42] text-white hover:bg-[#882437]">
          {mutation.isPending || akto.mutation.isPending ? <LoaderCircle className="animate-spin" /> : <Play />}
          {mutation.isPending || akto.mutation.isPending ? words('확인 중…', 'Checking…') : words('한 번 실행', 'Run once')}
        </Button>
        {mutation.isError && <p role="alert" className="mt-3 text-sm text-danger">{words('결과를 받지 못했습니다. 실행 기록에서 접수 여부를 확인하세요.', 'No result received. Check run history before trying again.')}</p>}
        {akto.mutation.isError && <p role="alert" className="mt-3 text-sm text-danger">{akto.mutation.error.message}</p>}
      </aside>
    </div>
  </fieldset>{aktoSelected && akto.result && <AktoRunSummary result={akto.result} />}
    <RedCatalog openResponse={openResponse} templates={akto.templates.data?.templates} selectTemplate={id => {
      setAktoSelected(true); setTemplateId(id); akto.clearResult();
      document.getElementById('red-check-selection')?.scrollIntoView?.({ behavior: 'smooth', block: 'start' });
    }} />
  </div>;
}

export function RedCheckPanel({ target, onComplete, clearTarget, initialAkto = false, openResponse }: { target: RedCheckTarget | null; onComplete: (id: string) => void; clearTarget: () => void; initialAkto?: boolean; openResponse: (category?: string) => void }) {
  const words = useRedWords();
  const catalog = useQuery({ queryKey: ['red-check-catalog'], queryFn: ({ signal }) => getCatalog(signal), retry: false });
  if (catalog.isPending) return <p role="status" className="text-sm text-muted-foreground">{words('테스트 환경을 불러오는 중…', 'Loading test environments…')}</p>;
  if (catalog.isError) return <div role="alert" className="flex items-center gap-3 text-sm">{words('테스트 환경을 불러오지 못했습니다.', 'Could not load test environments.')}
    <Button variant="outline" onClick={() => catalog.refetch()}>{words('다시 불러오기', 'Retry')}</Button></div>;
  let environments = catalog.data.environments;
  if (target) {
    const matches = inventoryMatches(environments, target);
    if (matches.length === 0) return <section className="space-y-3 rounded-lg border border-line bg-card p-5">
      <h2 className="text-base font-semibold">{words('등록된 QA 환경 없음', 'No registered QA environment')}</h2>
      <p className="break-all font-mono text-sm">{[target.service, target.method + ' ' + target.path].filter(Boolean).join(' / ')}</p>
      <p className="text-sm text-muted-foreground">{words('이 API에 연결된 테스트 환경이 있어야 점검을 실행할 수 있습니다.', 'This API needs a registered test environment before it can run.')}</p>
      <Button variant="outline" onClick={clearTarget}>{words('다른 API 선택', 'Choose another API')}</Button>
    </section>;
    environments = environments.filter(env => matches.some(match => match.environment.id === env.id)).map(env => ({
      ...env, apis: matches.filter(match => match.environment.id === env.id).map(match => match.api),
    }));
  }
  return <CheckForm key={JSON.stringify(target)} environments={environments} target={target} onComplete={onComplete}
    initialAkto={initialAkto} openResponse={openResponse} />;
}
