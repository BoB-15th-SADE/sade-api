import { Link } from 'react-router';
import { Settings2 } from 'lucide-react';
import { useT } from '../../i18n/i18n';
import { FrameworkChecksView } from './FrameworkChecksView';
import { AssessmentEvidencePanel, AssessmentEvidenceProvider, AssessmentEvidenceToolbar } from './AssessmentEvidence';
import { Button } from '@/components/ui/button';

// The assessment page: rule-judged framework checks. AI is the chat, opened from a check with "Ask AI".
export function AssessmentWorkspace({ runId }: { runId: string | null }) {
  const t = useT();
  return <AssessmentEvidenceProvider><div className="@container flex min-w-0 flex-col gap-5">
    <div className="flex flex-wrap items-center justify-end gap-2"><AssessmentEvidenceToolbar /><Button asChild variant="outline"><Link to="/ai-configuration"><Settings2 className="size-4" />{t('Configuration')}</Link></Button></div>
    <AssessmentEvidencePanel />
    {runId !== null ? <FrameworkChecksView runId={runId} /> : <p role="status" className="text-[14px] text-muted-foreground">{t('No completed analysis. Target assets are unavailable.')}</p>}
  </div></AssessmentEvidenceProvider>;
}
