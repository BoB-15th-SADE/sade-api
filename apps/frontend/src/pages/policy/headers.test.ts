// Table headers and severity names on the Policy screens stay English in Korean too.
import { describe, expect, it } from 'vitest';
import { localize } from '../../i18n/i18n';
import { POLICY_CATEGORIES } from '../../api/policy';
import { SEVERITY_LABEL } from './ui';

const FIXED = ['Category', 'Severity', 'Policy', 'OWASP', 'On', 'Ready', 'Needs data', ...Object.values(SEVERITY_LABEL), ...POLICY_CATEGORIES.map(([, label]) => label)];

describe('Policy screen labels', () => {
  it.each(FIXED)('%s stays English in Korean', label => {
    expect(localize('ko', label)).toBe(label);
  });
});
