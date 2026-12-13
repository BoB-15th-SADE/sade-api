import { useSearchParams } from 'react-router';
import { useRun } from '../api/run';
import { ErrorState, Loading } from '../components/states';
import { PageHead } from '../layout/Shell';
import { useT } from '../i18n/i18n';
import { AssessmentWorkspace } from './assessments/AssessmentWorkspace';

export function AssessmentsPage() {
  const t = useT(), { run } = useRun(), [params] = useSearchParams();
  const selected = params.get('run_id');
  return <>
    <PageHead title={t('Action list')} />
    {selected !== null ? <AssessmentWorkspace key={selected} runId={selected} /> :
      run.kind === 'loading' ? <Loading /> :
      run.kind === 'error' ? <ErrorState error={run.error} what="status" onRetry={run.retry} flush /> :
      <AssessmentWorkspace key={run.runId ?? 'no-run'} runId={run.runId} />}
  </>;
}
