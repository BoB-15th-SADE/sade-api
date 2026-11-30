import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { expect, it } from 'vitest';
import { PRIORITY_REASON, matrixLabel } from './priority';
import { priorityWords } from './priority-words';
import { localize } from '../i18n/i18n';
import { ORDER_PRIORITY_V4 } from '../mocks/priority';

const catalog = resolve(dirname(fileURLToPath(import.meta.url)), '../../../backend/src/sade_backend/services/priority_labels.json');
const labels = JSON.parse(readFileSync(catalog, 'utf-8'));

it('matches the backend rule and missing-input labels in both languages', () => {
  expect(Object.keys(PRIORITY_REASON).sort()).toEqual(Object.keys(labels.rules).sort());
  for (const [dictionary, expected] of [[PRIORITY_REASON, labels.rules], [priorityWords, labels.inputs]]) {
    for (const [code, pair] of Object.entries(expected)) {
      const word = dictionary[code];
      expect([word, localize('ko', word)], code).toEqual(pair);
    }
  }
});

it('renders the same matrix terms as the workbook in both languages', () => {
  const p = structuredClone(ORDER_PRIORITY_V4);
  const assessment = p.assessment;
  for (const [i, lang] of ['en', 'ko'].entries()) {
    for (const impact of ['high', 'medium', 'low', 'unknown']) {
      for (const reach of ['public', 'partner', 'unknown']) {
        assessment.impact = impact;
        assessment.reachability = reach;
        expect(matrixLabel(p, text => localize(lang, text))).toBe(
          `${labels.matrix[impact][i]} × ${labels.matrix[reach][i]} → ${assessment.matrix_rank}`,
        );
      }
    }
  }
});
