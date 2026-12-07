// The sidebar uses its own Korean words. Shared page and tab titles retain their original translations.
import { describe, expect, it } from 'vitest';
import { localize } from '../../i18n/i18n';
import { isGroup, NAV, type NavGroup, type NavLink } from '../../layout/nav';

const names = (items: (NavLink | NavGroup)[]): string[] => items.flatMap(x => (isGroup(x) ? [x.label, ...names(x.subs)] : [x.label]));
const MENU = NAV.flatMap(n => (n.kind === 'link' ? [n.label] : n.kind === 'group' ? [n.label, ...names(n.subs)] : []));

describe('shared page and tab titles', () => {
  it.each([...MENU, 'Settings'])('%s stays English in Korean', label => {
    expect(localize('ko', label)).toBe(label);
  });
});

describe('sidebar order', () => {
  it('starts with Overview, has no Get started or Scans, and no divider at an end or twice in a row', () => {
    const top = NAV.map(n => (n.kind === 'divider' ? '|' : n.label));
    expect(top).toEqual(['Overview', 'Connect', '|', 'APIs', 'Rules', 'SADE AI']);
    const apis = NAV.find(n => n.kind === 'group' && n.label === 'APIs');
    expect(apis?.kind === 'group' && apis.subs).toEqual([
      { id: 'inventory', label: 'Inventory' }, { id: 'flows', label: 'Flows' },
    ]);
    for (const label of ['Policy', 'Policies', 'Score']) expect(MENU).not.toContain(label);
    const rules = NAV.find(n => n.kind === 'group' && n.label === 'Rules');
    expect(rules?.kind === 'group' && rules.subs).toEqual([
      { id: 'datatypes', label: 'Data Types' }, { id: 'scoperules', label: 'Access Scope' },
    ]);
    expect(MENU).not.toContain('Get started');
    expect(MENU).not.toContain('Scans');
  });
});
