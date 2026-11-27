import type { AssessmentScore } from './types';

// The same required score contract is consumed by Overview and actual Assessments.
export function validAssessmentScore(value: unknown): value is AssessmentScore {
  if (!value || typeof value !== 'object') return false;
  const score = value as AssessmentScore;
  if (![score.evaluated, score.satisfied, score.excluded].every(n => Number.isSafeInteger(n) && n >= 0) ||
      score.satisfied > score.evaluated) return false;
  if (score.evaluated === 0) return score.status === 'not_assessed' && score.score === null;
  return score.status === 'ready' && typeof score.score === 'number' && Number.isFinite(score.score) &&
    score.score >= 0 && score.score <= 100 &&
    Math.abs(score.score - score.satisfied / score.evaluated * 100) < 1e-8;
}
