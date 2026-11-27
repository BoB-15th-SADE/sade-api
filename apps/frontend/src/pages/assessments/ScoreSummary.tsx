import type { AssessmentScore } from '../../api/types';
import { motion, useReducedMotion } from 'motion/react';
import { Hint } from '../../components/values';
import { useT } from '../../i18n/i18n';

export function ScoreSummary({ score }: { score: AssessmentScore }) {
  const t = useT(), reduce = useReducedMotion();
  return <div className="flex flex-col items-center justify-center gap-2 px-5 py-5">
    <Hint hint={t('The share of good checks among the checks SADE judged as vulnerable or good. Insufficient evidence, manual review and not applicable checks are excluded.')}>
      {score.score === null ? <svg viewBox="0 0 200 112" className="h-auto w-full max-w-[260px]" role="img" aria-label={t('Assessments Score: not assessed')}>
        <path d="M 20 100 A 80 80 0 0 1 180 100" fill="none" stroke="currentColor" strokeWidth="16" strokeLinecap="round" className="text-line" />
        <text x="100" y="94" textAnchor="middle" fontSize="34" fontWeight="650" fill="currentColor">—</text>
      </svg> : <svg viewBox="0 0 200 112" className="h-auto w-full max-w-[260px]" role="img" aria-label={t('Assessments Score') + ': ' + Math.round(score.score) + '%'}>
        <path d="M 20 100 A 80 80 0 0 1 180 100" fill="none" stroke="currentColor" strokeWidth="16" strokeLinecap="round" className="text-line" />
        {score.score > 0 && <motion.path key={score.score} d="M 20 100 A 80 80 0 0 1 180 100" fill="none" stroke="currentColor" strokeWidth="16" strokeLinecap="round" className="text-brand"
          initial={reduce ? false : { pathLength: 0 }} animate={{ pathLength: score.score / 100 }} transition={{ duration: reduce ? 0 : 0.8, ease: 'easeOut' }} />}
        <text x="100" y="94" textAnchor="middle" fontSize="34" fontWeight="650" fill="currentColor" className="text-foreground tabular-nums">{Math.round(score.score)}%</text>
      </svg>}
    </Hint>
    <p className="m-0 text-[14px] text-muted-foreground">{score.score === null ? t('Not assessed yet') : t('{satisfied} of {evaluated} judged checks good', { satisfied: score.satisfied, evaluated: score.evaluated })}</p>
    {score.excluded > 0 && <span className="text-[13px] text-muted-foreground">{t('Excluded items')}: {score.excluded}</span>}
  </div>;
}
