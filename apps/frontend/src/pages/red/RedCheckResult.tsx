import { useEffect, useId, useRef, useState, type FormEvent } from 'react';
import { ArrowUp, CheckCircle2, CircleAlert, CircleHelp } from 'lucide-react';
import { Button } from '../../components/ui/button';
import { Input } from '../../components/ui/input';
import { useLang } from '../../i18n/i18n';
import { askAboutRun, type Answer, type RunResult, type Verdict } from './api';
import { useRedWords } from './words';

function ResultQuestion({ runId }: { runId: string }) {
  const words = useRedWords();
  const { lang } = useLang();
  const inputId = useId();
  const [question, setQuestion] = useState('');
  const [reply, setReply] = useState<{ question: string; response: Answer } | null>(null);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  const sending = useRef(false);
  async function ask(event: FormEvent) {
    event.preventDefault();
    const text = question.trim();
    if (!text || text.length > 500 || sending.current) return;
    sending.current = true;
    setBusy(true);
    setFailed(false);
    setReply(null);
    try {
      const response = await askAboutRun(runId, text, lang);
      setReply({ question: text, response });
      setQuestion('');
    } catch {
      setFailed(true);
    } finally {
      sending.current = false;
      setBusy(false);
    }
  }
  return <form onSubmit={ask} className="space-y-2 border-t border-line pt-4">
    <label htmlFor={inputId} className="text-sm font-semibold">{words('이 결과에 대해 질문하기', 'Ask about this result')}</label>
    <div className="flex items-center gap-2">
      <Input id={inputId} value={question} maxLength={500} disabled={busy} autoComplete="off"
        placeholder={words('왜 이런 결과가 나왔나요?', 'Why did I get this result?')}
        onChange={e => setQuestion(e.target.value)} className="h-10 min-w-0 flex-1" />
      <Button type="submit" variant="outline" size="icon-lg" aria-label={words('질문 보내기', 'Send question')} disabled={busy || !question.trim()}><ArrowUp /></Button>
    </div>
    <div role="status" aria-live="polite" className="text-sm">
      {busy && words('답변을 준비하고 있어요…', 'Preparing an answer…')}
      {failed && <p className="text-danger">{words('답변을 불러오지 못했어요. 질문을 다시 보내 주세요.', 'Could not load the answer. Try sending your question again.')}</p>}
      {reply && <div className="space-y-2 rounded-md border border-line bg-sunk p-3">
        <p className="break-words font-medium">{reply.question}</p>
        <p className="text-xs font-semibold text-muted-foreground">{reply.response.source === 'gemini' ? 'Gemini' : words('로컬 설명', 'Local explanation')}</p>
        <p className="whitespace-pre-line break-words leading-relaxed">{reply.response.answer}</p>
        {reply.response.notice && <p className="text-xs text-muted-foreground">{reply.response.notice}</p>}
      </div>}
    </div>
  </form>;
}

export function ResultBadge({ verdict }: { verdict: Verdict }) {
  const words = useRedWords();
  const appearance = {
    match: { name: words('기대와 일치', 'Matches policy'), icon: CheckCircle2, color: 'text-ok bg-ok-bg' },
    mismatch: { name: words('기대와 다름', 'Policy mismatch'), icon: CircleAlert, color: 'text-danger bg-danger-bg' },
    inconclusive: { name: words('판단 보류', 'Inconclusive'), icon: CircleHelp, color: 'text-amber bg-amber-bg' },
  }[verdict];
  return <span className={'inline-flex items-center gap-1.5 rounded px-2 py-1 text-xs font-semibold ' + appearance.color}>
    <appearance.icon aria-hidden="true" className="size-3.5" />{appearance.name}
  </span>;
}

export function RedCheckResult({ result }: { result: RunResult }) {
  const words = useRedWords();
  const { lang } = useLang();
  const heading = useRef<HTMLHeadingElement>(null);
  const headingId = useId();
  useEffect(() => { heading.current?.focus(); }, []);
  const checkedAt = new Date(result.checked_at);
  return <section aria-labelledby={headingId} className="space-y-4 rounded-lg border border-line bg-card p-4 sm:p-5">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h3 id={headingId} tabIndex={-1} ref={heading} className="text-base font-semibold outline-none">{words('점검 결과', 'Check result')}</h3>
      <ResultBadge verdict={result.verdict} />
    </div>
    <div className="rounded-md border border-line bg-sunk px-3.5 py-3">
      <p className="break-all font-mono text-sm font-semibold">{result.method} {result.path}</p>
      <p className="mt-1 text-xs leading-relaxed text-muted-foreground">{[
        words(result.environment, result.environment_en), words(result.scenario, result.scenario_en), words(result.role, result.role_en),
      ].join(' · ')}</p>
      <dl className="mt-3 grid gap-x-3 gap-y-1.5 text-sm sm:grid-cols-[max-content_1fr]">
        <dt className="text-muted-foreground">{words('기대 결과', 'Expected result')}</dt><dd>{words(result.expected, result.expected_en)}</dd>
        <dt className="text-muted-foreground">{words('실제 응답', 'Actual response')}</dt>
        <dd>{result.status_code !== null && <b className="me-1.5 font-mono text-xs">HTTP {result.status_code}</b>}{words(result.observed, result.observed_en)}</dd>
      </dl>
      {Number.isFinite(checkedAt.valueOf()) && <time dateTime={result.checked_at} className="mt-2 block text-xs text-muted-foreground">
        {checkedAt.toLocaleString(lang === 'ko' ? 'ko-KR' : 'en-US')}
      </time>}
    </div>
    <ResultQuestion runId={result.id} />
  </section>;
}
