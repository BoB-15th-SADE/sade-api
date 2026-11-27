"""Existing rule validation and field/path configuration; no observed values."""
import copy
import re

# The one original, shared with backend Data Types and the stream VRL: it also refuses what Python and VRL read
# differently (sade_common.sensitive.portable).
from sade_common.sensitive import compile_pattern

CATEGORIES = ('personal', 'financial', 'credential')

MODES = ('builtin', 'field', 'path', 'value')

def definitions(cfg, builtins):
    result = dict(builtins)
    for item in cfg.get('custom_types', []):
        result[item['id']] = {**item, 'code': item['label'], 'aliases': [], 'sensitivity': 'high', 'legacy': False,
                              'custom': True, 'profile': {'method': 'Custom rules', 'scope': 'Configured field or full-value conditions'}}
    return result

def default_rule(kind, definition, cfg):
    original = {'id': 'builtin:' + kind, 'type': kind, 'mode': 'builtin', 'names': definition['aliases'],
                'pattern': '', 'api': '*', 'location': 'any', 'enabled': True}
    override = next((r for r in cfg.get('rules', []) if r['id'] == original['id']), None)
    return {**original, **(override or {}), 'origin': 'builtin', 'modified': bool(override)}

def user_rules(cfg):
    result = [{**r, 'origin': 'custom'} for r in cfg.get('rules', []) if r['mode'] != 'builtin']
    for group, mode in (('aliases', 'field'), ('bindings', 'path')):
        for index, item in enumerate(cfg.get(group, [])):
            result.append({'id': group + ':' + str(index), 'type': item['type'], 'mode': mode,
                           'names': [item['key']] if mode == 'field' else [], 'path': item.get('path', ''),
                           'pattern': '', 'api': item.get('api', '*'), 'location': item.get('location', 'any'),
                           'enabled': True, 'origin': 'legacy', **{k:item[k] for k in ('subject_role','semantic_item') if k in item}})
    return result

def validate(cfg, builtins, locations):
    custom = cfg.get('custom_types', [])
    rules = cfg.get('rules', [])
    if not isinstance(custom, list) or len(custom) > 100 or not isinstance(rules, list) or len(rules) > 300:
        raise ValueError('Up to 100 custom data types and 300 rules are supported.')
    ids, labels = set(builtins), {t['label'].casefold() for t in builtins.values()}
    clean_types = []
    for item in custom:
        if not isinstance(item, dict) or set(item) != {'id', 'label', 'category'}:
            raise ValueError('A custom data type requires a name and category.')
        kind, label = item['id'], item['label']
        if not isinstance(kind, str) or not re.fullmatch(r'custom_[a-z0-9_]{1,56}', kind) or kind in ids:
            raise ValueError('Use a unique custom data type ID.')
        if not isinstance(label, str) or not re.fullmatch(r'[A-Z][A-Z0-9_]{1,47}', label) or label.casefold() in labels:
            raise ValueError('Use a unique data type name with 2–48 uppercase letters, digits or underscores.')
        if item['category'] not in CATEGORIES:
            raise ValueError('Select a supported category.')
        clean_types.append(copy.deepcopy(item)); ids.add(kind); labels.add(label.casefold())
    clean_rules, rule_ids = [], set()
    for item in rules:
        if not isinstance(item, dict) or set(item) - {'id','type','mode','names','path','pattern','api','location','enabled'}:
            raise ValueError('Invalid rule fields.')
        rid, kind, mode = item.get('id'), item.get('type'), item.get('mode')
        if not isinstance(rid, str) or not re.fullmatch(r'(?:builtin:[a-z_]+|rule_[a-zA-Z0-9_-]{1,64})', rid) or rid in rule_ids:
            raise ValueError('Use a unique rule ID.')
        if kind not in ids or mode not in MODES or not isinstance(item.get('enabled', True), bool):
            raise ValueError('Select a supported data type and matching method.')
        if (mode == 'builtin') != rid.startswith('builtin:') or mode == 'builtin' and (kind not in builtins or rid != 'builtin:' + kind):
            raise ValueError('Built-in rules must keep their original data type and matching method.')
        names = item.get('names', [])
        if not isinstance(names, list) or len(names) > 100 or any(not isinstance(n, str) or not n.strip() or len(n) > 100 for n in names):
            raise ValueError('Use up to 100 field names of 1–100 characters.')
        if mode == 'field' and not names:
            raise ValueError('Enter at least one field name.')
        path, pattern, api, location = (item.get(k, d) for k,d in (('path',''),('pattern',''),('api','*'),('location','any')))
        if any(not isinstance(v, str) for v in (path, pattern, api, location)):
            raise ValueError('Rule conditions must be text.')
        if mode == 'path' and (not path.startswith(('$','/')) or len(path) > 300):
            raise ValueError('Enter a field path starting with $ or a JSON Pointer starting with /.')
        if mode not in ('path',) and path:
            raise ValueError('A field path is only supported for a field-path rule.')
        if location not in ('any', *locations) or not api or len(api) > 300:
            raise ValueError('Select a supported API scope and location.')
        if mode == 'value' and not pattern:
            raise ValueError('Enter a regular expression.')
        if mode in ('field','path') and pattern:
            raise ValueError('Use a separate value-pattern rule for a value-only condition.')
        if pattern: compile_pattern(pattern)
        clean_rules.append({'id':rid, 'type':kind, 'mode':mode, 'names':list(dict.fromkeys(n.strip() for n in names)),
                            'path':path if mode=='path' else '', 'pattern':pattern, 'api':api, 'location':location,
                            'enabled':item.get('enabled', True)})
        rule_ids.add(rid)
    cfg.update(custom_types=clean_types, rules=clean_rules)
    return cfg
