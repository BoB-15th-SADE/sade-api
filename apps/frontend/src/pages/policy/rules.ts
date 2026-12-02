import type { CustomRule, DataImpact, SensitiveRules, SensitiveRulesPut } from '../../api/policy';

// The PUT replaces every user rule, so each change sends the whole list.
export const userRules = (s: SensitiveRules): (CustomRule & { id: string })[] =>
  s.types.flatMap(type => (type.rules ?? []).filter(r => !r.builtin).map(r => ({ id: r.id, type_id: type.id, mode: r.mode, names: r.names, pattern: r.pattern, enabled: r.enabled })));

export const enabledTypes = (s: SensitiveRules) => s.types.filter(t => t.enabled !== false).map(t => t.id);

// Only the levels people changed; a type left out keeps its built-in impact. The PUT replaces the whole map too.
export const savedImpacts = (s: SensitiveRules): Record<string, DataImpact> =>
  Object.fromEntries(s.types.flatMap(t => t.impact && t.impact !== t.default_impact ? [[t.id, t.impact]] : []));

export function putBody(s: SensitiveRules, change: { enabled_types?: string[]; custom_rules?: CustomRule[]; impacts?: Record<string, DataImpact> }): SensitiveRulesPut {
  return {
    base_version: s.version ?? 0,
    enabled_types: change.enabled_types ?? enabledTypes(s),
    custom_rules: change.custom_rules ?? userRules(s).map(({ id: _, ...r }) => r),
    impacts: change.impacts ?? savedImpacts(s),
  };
}

export const canEdit = (s: SensitiveRules | undefined) => !!s && !s.read_only && typeof s.version === 'number';
