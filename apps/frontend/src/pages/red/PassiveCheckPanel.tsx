import { useEffect, useId, useRef, useState, type FormEvent } from 'react';
import { CheckCircle2, ChevronRight, CircleAlert, CircleHelp, CircleMinus, FlaskConical, Play } from 'lucide-react';
import { Button } from '../../components/ui/button';
import { Input } from '../../components/ui/input';
import { evaluatePassiveChecks, parsePassiveSample, passiveCategories, type PassiveResult } from './passiveChecks';
import { useRedWords } from './words';

type ResponseInput = Parameters<typeof parsePassiveSample>[0];
type SampleError = Extract<ReturnType<typeof parsePassiveSample>, { ok: false }>;

const emptyResponse: ResponseInput = { status: '', transport: 'unknown', headers: '' };
const sampleResponse: ResponseInput = {
  status: '200',
  transport: 'https',
  headers: [
    'Content-Type: text/html; charset=utf-8',
    'X-Content-Type-Options: nosniff',
    "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'",
    'Access-Control-Allow-Origin: *',
    'Access-Control-Allow-Credentials: true',
    'Server: DemoServer/1.0',
    'Allow: GET, HEAD',
  ].join('\n'),
};
const checksById = new Map(passiveCategories.flatMap(category => category.checks.map(check => [check.id, check] as const)));

function PassiveResultList({ results, isSample }: { results: PassiveResult[]; isSample: boolean }) {
  const words = useRedWords();
  const headingId = useId();
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => { heading.current?.focus(); }, [results]);
  const statusStyles = {
    pass: { label: words('관측 기준 충족', 'Meets observed criteria'), icon: CheckCircle2, color: 'text-ok bg-ok-bg' },
    review: { label: words('확인 필요', 'Needs review'), icon: CircleAlert, color: 'text-amber bg-amber-bg' },
    inconclusive: { label: words('판단 보류', 'Inconclusive'), icon: CircleHelp, color: 'text-amber bg-amber-bg' },
    'not-applicable': { label: words('해당 없음', 'Not applicable'), icon: CircleMinus, color: 'text-muted-foreground bg-sunk' },
  };

  return <section aria-labelledby={headingId} className="overflow-hidden rounded-lg border border-line bg-card">
    <div className="border-b border-line p-4 sm:p-5">
      <h2 ref={heading} id={headingId} tabIndex={-1} className="text-base font-semibold outline-none">
        {words('응답 분석 결과', 'Response analysis results')}
      </h2>
      <p className="mt-1 text-sm text-muted-foreground">
        {isSample ? words('예시 응답 한 건을 분석한 결과예요.', 'These findings are from the sample response.')
          : words('붙여 넣은 응답 한 건에 대한 판정이에요.', 'These findings apply to the single response you provided.')}
      </p>
    </div>
    <ul className="divide-y divide-line">
      {results.map(result => {
        const check = checksById.get(result.id);
        const { label, icon: Icon, color } = statusStyles[result.status];
        return <li key={result.id} className="space-y-2 p-4 sm:px-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold">{check ? words(check.labelKo, check.labelEn) : result.id}</h3>
            <span className={`inline-flex items-center gap-1.5 rounded px-2 py-1 text-xs font-semibold ${color}`}>
              <Icon aria-hidden="true" className="size-3.5" />
              {label}
            </span>
          </div>
          <p className="text-sm leading-relaxed text-muted-foreground">{words(result.evidenceKo, result.evidenceEn)}</p>
        </li>;
      })}
    </ul>
  </section>;
}

export function PassiveCheckPanel({ initialCategory }: { initialCategory?: string } = {}) {
  const words = useRedWords();
  const id = useId();
  const startingCategory = passiveCategories.find(category => category.id === initialCategory);
  const [categoryId, setCategoryId] = useState(() => startingCategory?.id ?? passiveCategories[0]?.id);
  const [selected, setSelected] = useState(() => new Set(startingCategory?.checks.map(check => check.id)));
  const [response, setResponse] = useState(emptyResponse);
  const [error, setError] = useState<SampleError | null>(null);
  const [results, setResults] = useState<PassiveResult[] | null>(null);
  const statusInput = useRef<HTMLInputElement>(null);
  const headersInput = useRef<HTMLTextAreaElement>(null);
  const category = passiveCategories.find(item => item.id === categoryId);
  const categorySelected = category?.checks.every(check => selected.has(check.id));

  function selectChecks(ids: readonly string[], checked: boolean) {
    setSelected(previous => {
      const next = new Set(previous);
      for (const checkId of ids) {
        if (checked) next.add(checkId);
        else next.delete(checkId);
      }
      return next;
    });
    setResults(null);
  }

  function updateResponse(patch: Partial<ResponseInput>) {
    setResponse(previous => ({ ...previous, ...patch }));
    setError(null);
    setResults(null);
  }

  function loadSample() {
    setResponse(sampleResponse);
    setError(null);
    setResults(null);
  }

  function run(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selected.size) return;
    const parsed = parsePassiveSample(response);
    if (!parsed.ok) {
      setError(parsed);
      if (parsed.field === 'status') statusInput.current?.focus();
      else headersInput.current?.focus();
      return;
    }
    setError(null);
    setResults(evaluatePassiveChecks(parsed.sample, [...selected]));
  }

  return <div className="@container grid gap-4">
    <form onSubmit={run} className="grid min-w-0 items-start gap-4 @[920px]:grid-cols-[minmax(0,1.6fr)_minmax(18rem,1fr)]">
      <section className="min-w-0 overflow-hidden rounded-lg border border-line bg-card">
        <header className="flex flex-wrap items-center justify-between gap-2 border-b border-line p-4 sm:px-5">
          <h2 className="text-base font-semibold">{words('점검 항목', 'Checks')}</h2>
          <div className="flex flex-wrap items-center gap-2">
            <p aria-live="polite" className="text-sm tabular-nums text-muted-foreground">
              {words(`${selected.size}개 선택`, `${selected.size} selected`)}
            </p>
            <Button type="button" variant="ghost" size="sm" disabled={!selected.size}
              onClick={() => selectChecks([...selected], false)}>
              {words('선택 해제', 'Clear selection')}
            </Button>
          </div>
        </header>
        <div className="grid @[540px]:grid-cols-[minmax(10rem,0.9fr)_minmax(0,1.25fr)]">
          <div className="min-w-0 border-b border-line @[540px]:border-e @[540px]:border-b-0">
            <h3 className="border-b border-line bg-sunk px-4 py-2 text-xs font-semibold text-muted-foreground">
              {words('카테고리', 'Categories')}
            </h3>
            <ul className="divide-y divide-line">
              {passiveCategories.map(item => {
                const active = item.id === categoryId;
                const count = item.checks.filter(check => selected.has(check.id)).length;
                return <li key={item.id}>
                  <button type="button" aria-pressed={active} onClick={() => setCategoryId(item.id)}
                    className={'flex min-h-11 w-full items-center gap-2.5 border-s-2 px-3 py-2.5 text-start text-sm focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring ' +
                      (active ? 'border-danger bg-danger-bg/50 font-medium' : 'border-transparent hover:bg-hover')}>
                    <span className="flex-1 [overflow-wrap:anywhere]">{words(item.labelKo, item.labelEn)}</span>
                    <span className="shrink-0 text-xs tabular-nums text-muted-foreground"
                      aria-label={words(`${item.checks.length}개 중 ${count}개 선택`, `${count} of ${item.checks.length} selected`)}>
                      {count}/{item.checks.length}
                    </span>
                    <ChevronRight aria-hidden="true" className={`size-4 shrink-0 ${active ? 'text-danger' : 'text-muted-foreground'}`} />
                  </button>
                </li>;
              })}
            </ul>
          </div>
          {category && <div role="group" aria-label={words(category.labelKo, category.labelEn)} className="min-w-0">
            <div className="flex min-h-8 flex-wrap items-center justify-between gap-x-2 border-b border-line bg-sunk px-4 py-1">
              <h3 className="py-1 text-xs font-semibold text-muted-foreground">{words('세부 테스트', 'Tests')}</h3>
              <Button type="button" variant="ghost" size="xs"
                onClick={() => selectChecks(category.checks.map(check => check.id), !categorySelected)}>
                {categorySelected ? words('카테고리 선택 해제', 'Clear category') : words('카테고리 전체 선택', 'Select category')}
              </Button>
            </div>
            <ul className="divide-y divide-line">
              {category.checks.map(check => <li key={check.id}>
                <label className="flex min-h-11 cursor-pointer items-center gap-3 px-4 py-2.5 text-sm hover:bg-hover">
                  <input type="checkbox" checked={selected.has(check.id)} onChange={e => selectChecks([check.id], e.target.checked)}
                    className="size-4 shrink-0 accent-primary focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring" />
                  <span className="[overflow-wrap:anywhere]">{words(check.labelKo, check.labelEn)}</span>
                </label>
              </li>)}
            </ul>
          </div>}
        </div>
      </section>

      <section className="min-w-0 space-y-4 rounded-lg border border-line bg-card p-4 sm:p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-base font-semibold">{words('수집한 HTTP 응답', 'Captured HTTP response')}</h2>
          <Button type="button" variant="outline" size="sm" onClick={loadSample}>
            <FlaskConical aria-hidden="true" />{words('샘플 불러오기', 'Load sample')}
          </Button>
        </div>
        <div className="grid grid-cols-2 gap-3">
          <div className="min-w-0">
            <label htmlFor={`${id}-status`} className="mb-1.5 block text-sm font-medium">{words('HTTP 상태 코드', 'HTTP status code')}</label>
            <Input id={`${id}-status`} ref={statusInput} type="text" inputMode="numeric" autoComplete="off" placeholder="200"
              aria-invalid={error?.field === 'status' || undefined}
              aria-describedby={error?.field === 'status' ? `${id}-error` : undefined}
              value={response.status} onChange={e => updateResponse({ status: e.target.value })} className="h-9 font-mono" />
          </div>
          <div className="min-w-0">
            <label htmlFor={`${id}-transport`} className="mb-1.5 block text-sm font-medium">{words('전송 방식', 'Transport')}</label>
            <select id={`${id}-transport`} value={response.transport}
              onChange={e => updateResponse({ transport: e.target.value as ResponseInput['transport'] })}
              className="h-9 w-full rounded-md border border-input bg-background px-2.5 text-sm focus-visible:outline-2 focus-visible:outline-ring">
              <option value="unknown">{words('알 수 없음', 'Unknown')}</option>
              <option value="https">HTTPS</option>
              <option value="http">HTTP</option>
            </select>
          </div>
        </div>
        <div>
          <label htmlFor={`${id}-headers`} className="mb-1.5 block text-sm font-medium">{words('응답 헤더', 'Response headers')}</label>
          <textarea id={`${id}-headers`} ref={headersInput} spellCheck={false} rows={7}
            aria-invalid={error?.field === 'headers' || undefined}
            aria-describedby={error?.field === 'headers' ? `${id}-header-hint ${id}-error` : `${id}-header-hint`}
            placeholder="Content-Type: application/json"
            className="min-h-32 w-full resize-y rounded-md border border-input bg-sunk p-2.5 font-mono text-sm leading-relaxed focus-visible:outline-2 focus-visible:outline-ring aria-invalid:border-destructive"
            value={response.headers} onChange={e => updateResponse({ headers: e.target.value })} />
          <p id={`${id}-header-hint`} className="mt-1.5 text-xs leading-relaxed text-muted-foreground">
            {words('헤더를 한 줄에 하나씩 붙여 넣으세요. 쿠키 같은 비밀 값은 제외하세요.', 'Paste one header per line. Omit secrets such as cookies.')}
          </p>
        </div>
        {error && <p role="alert" id={`${id}-error`} className="text-sm text-danger">{words(error.messageKo, error.messageEn)}</p>}
        <div className="space-y-2">
          <Button type="submit" disabled={!selected.size} className="h-10 w-full bg-[#a52f42] text-white hover:bg-[#882437]">
            <Play aria-hidden="true" />{words('테스트 실행', 'Run test')}
          </Button>
          <p className="text-xs leading-relaxed text-muted-foreground">
            {words('붙여 넣은 응답을 브라우저에서 분석해요.', 'The browser analyzes the pasted response locally.')}
          </p>
        </div>
      </section>
    </form>
    {results && <PassiveResultList results={results} isSample={response === sampleResponse} />}
  </div>;
}
