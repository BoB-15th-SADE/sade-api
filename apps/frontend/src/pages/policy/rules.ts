import type { CustomRule, SensitiveRules, SensitiveRulesPut } from '../../api/policy';

// The PUT replaces every user rule, so each change sends the whole list.
export const userRules = (s: SensitiveRules): (CustomRule & { id: string })[] =>
  s.types.flatMap(type => (type.rules ?? []).filter(r => !r.builtin).map(r => ({ id: r.id, type_id: type.id, mode: r.mode, names: r.names, pattern: r.pattern, enabled: r.enabled })));

export const enabledTypes = (s: SensitiveRules) => s.types.filter(t => t.enabled !== false).map(t => t.id);

export function putBody(s: SensitiveRules, change: { enabled_types?: string[]; custom_rules?: CustomRule[] }): SensitiveRulesPut {
  return {
    base_version: s.version ?? 0,
    enabled_types: change.enabled_types ?? enabledTypes(s),
    custom_rules: change.custom_rules ?? userRules(s).map(({ id: _, ...r }) => r),
  };
}

export const canEdit = (s: SensitiveRules | undefined) => !!s && !s.read_only && typeof s.version === 'number';
