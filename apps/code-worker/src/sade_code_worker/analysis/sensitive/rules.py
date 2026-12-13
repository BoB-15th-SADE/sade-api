"""Static subset of privacy-2.1.1: no value evidence or runtime lookup."""
import copy
import fnmatch
import json
import re
from dataclasses import dataclass, field
from datetime import date
from sade_common.sensitive import code_worker_config, name_key

from . import rulebook
from .extraction import is_root_body_name
from .types import TYPES, ALL_TYPES, FORMAT_TYPES, EMAIL

PERSON = {'customer', 'customers', 'person', 'people', 'patient', 'patients', 'employee', 'employees', 'user', 'users', 'profile', 'owner', 'recipient', 'receiver', 'sender', 'contact', 'contacts'}

NONPERSON = {'product', 'products', 'file', 'files', 'server', 'service', 'services', 'network', 'build', 'metadata', 'company', 'order'}

POSTAL_LINES = {'street', 'street_address', 'road_name', 'detail_address', 'line1', 'line2', 'address_line1', 'address_line2',
                'address_line_1', 'address_line_2'}
POSTAL_PARTS = {'city', 'zip', 'zip_code', 'zipcode', 'postal_code', 'postcode', 'district', 'district_name',
                'state', 'state_name', 'province', 'province_name', 'state_or_province', 'state_or_province_name',
                'country', 'country_name', 'country_code'}
CONTACT_QUALIFIERS = PERSON | {'billing', 'shipping', 'home', 'work', 'office', 'primary', 'secondary', 'return'}
PASSWORD_MODIFIERS = {'new', 'old', 'current', 'previous', 'temporary', 'initial',
                      'confirm', 'confirmation', 'repeat', 'repeated', 'retype'}

LOCATIONS = ('request.body', 'response.body', 'request.header', 'response.header', 'request.query', 'request.path', 'request.cookie', 'response.cookie')

def normalize(key):
    text = re.sub(r'([a-z0-9])([A-Z])', r'\1_\2', str(key))
    return re.sub(r'[^\w]+', '_', text.lower()).strip('_')

def safe_key(key):
    text = str(key)
    if len(text)>256 or re.search(r'(?:\{|\[)\s*"',text) or EMAIL.search(text) or re.search(r'(?:\d[ .()-]?){7,}',text):
        return '[REDACTED_KEY]'
    return text

CREDENTIAL_TYPES = [k for k,t in TYPES.items() if t['category'] == 'credential']

OLD_DEFAULT_TYPES = {'name','email','phone','address','account_number','card_number','rrn','foreign_id','national_id','ci','di','health','biometric','credential'}

def config(settings):
    cfg = {**{'enabled_types': list(TYPES), 'bindings': [], 'exceptions': [], 'aliases': [], 'custom_types': [], 'rules': []}, **copy.deepcopy(settings.get('privacy', {}))}
    enabled = cfg.get('enabled_types')
    if isinstance(enabled, list):
        if set(enabled) == OLD_DEFAULT_TYPES:
            cfg['enabled_types'] = list(TYPES)
        elif 'credential' in enabled:
            cfg['enabled_types'] = list(dict.fromkeys([k for k in enabled if k != 'credential'] + CREDENTIAL_TYPES))
        # Preserve scoped legacy rules as legacy rules, never multiply one binding
        # into six types or infer a subtype from a previous aggregate grade.
        for group in ('bindings','aliases','exceptions'):
            for entry in cfg.get(group, []) if isinstance(cfg.get(group), list) else []:
                if isinstance(entry, dict) and entry.get('type') in ALL_TYPES and entry['type'] not in TYPES and entry['type'] not in cfg['enabled_types']:
                    cfg['enabled_types'].append(entry['type'])
    return cfg

def type_definitions(cfg):
    return rulebook.definitions(cfg, ALL_TYPES)

def validate_config(value):
    """A rule snapshot in this package's form. A Data Types payload as backend saves it (ops.sensitive_rules:
    {enabled_types, custom_rules}) is converted first (sade_common.sensitive.code_worker_config); its value rules are
    kept but never apply here (declarations have no values)."""
    if isinstance(value, dict) and ('custom_rules' in value or 'builtin_overrides' in value):
        value, _ = code_worker_config(value)
    if not isinstance(value, dict) or set(value) - {'enabled_types', 'bindings', 'exceptions', 'aliases', 'custom_types', 'rules'}:
        raise ValueError('Invalid privacy configuration fields.')
    if 'enabled_types' in value and (not isinstance(value['enabled_types'],list) or any(not isinstance(k,str) for k in value['enabled_types'])):
        raise ValueError('Select supported data types.')
    if 'enabled_types' in value and len(value['enabled_types']) != len(set(value['enabled_types'])):
        raise ValueError('Data types must be unique.')
    out = config({'privacy': value})
    rulebook.validate(out, ALL_TYPES, LOCATIONS)
    definitions = type_definitions(out)
    if not isinstance(out['enabled_types'], list) or any(x not in definitions for x in out['enabled_types']):
        raise ValueError('Select supported data types.')
    if len(out['enabled_types']) != len(set(out['enabled_types'])):
        raise ValueError('Data types must be unique.')
    for kind in ('bindings', 'exceptions', 'aliases'):
        if not isinstance(out[kind], list) or len(out[kind]) > 200:
            raise ValueError('Up to 200 entries per privacy configuration group.')
        for item in out[kind]:
            if not isinstance(item, dict) or item.get('type') not in definitions:
                raise ValueError('Each entry requires a supported type.')
            if any(not isinstance(v, (str, bool)) or (isinstance(v, str) and len(v) > 300) for v in item.values()):
                raise ValueError('Privacy entries use bounded text fields.')
            if item.get('location', 'any') not in ('any', *LOCATIONS):
                raise ValueError('Unsupported privacy location.')
            if kind in ('bindings', 'exceptions') and not item.get('path'):
                raise ValueError('A field path is required.')
            if kind == 'bindings' and item.get('subject_role', 'UNKNOWN') not in ('UNKNOWN', 'CUSTOMER', 'EMPLOYEE', 'PATIENT', 'DATA_SUBJECT', 'BUSINESS'):
                raise ValueError('Unsupported subject role.')
            if kind == 'exceptions':
                if not item.get('reason') or not item.get('api') or not item.get('expires'):
                    raise ValueError('Exceptions require an API, reason and expiry date.')
                try:
                    date.fromisoformat(item['expires'])
                except ValueError:
                    raise ValueError('Exception expiry must use YYYY-MM-DD.') from None
            if kind == 'aliases' and not item.get('key'):
                raise ValueError('An exact field alias is required.')
    return out

@dataclass
class Field:
    location: str
    tokens: tuple
    value: object = field(repr=False)
    peers: tuple = ()
    derived: bool = False
    root_name_owner: str | None = None

    @property
    def name(self):
        return str(next((t for t in reversed(self.tokens) if not isinstance(t, int)), 'value'))

    @property
    def pointer(self):
        if self.derived: return None
        return '/' + '/'.join(safe_key(t).replace('~', '~0').replace('/', '~1') for t in self.tokens) if self.tokens else ''

    def path(self, aggregate=False):
        result = '$'
        for token in self.tokens:
            if isinstance(token, int):
                if aggregate and not self.location.endswith('.body'): continue
                result += '[*]' if aggregate else '[' + str(token) + ']'
            elif safe_key(token) != str(token):
                result += '[' + json.dumps('[REDACTED_KEY]') + ']'
            elif re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', str(token)):
                result += '.' + token
            else:
                result += '[' + json.dumps(str(token), ensure_ascii=False) + ']'
        return result

def scoped(entry, api_id, f):
    return (fnmatch.fnmatchcase(api_id, entry.get('api', '*')) and
            entry.get('location', 'any') in ('any', f.location) and
            (not entry.get('path') or entry['path'] in (f.path(), f.path(True), f.pointer)))


def person_context(owner, peers):
    """A contact belongs to a record; it does not identify that record as a person."""
    evidence = {'full_name', 'first_name', 'last_name', 'given_name', 'family_name', 'person_name',
                'customer_id', 'patient_id'}
    for kind in ('rrn', 'foreign_id', 'birth_date'):
        evidence.update(normalize(n) for n in TYPES[kind]['aliases'])
    return owner not in NONPERSON and bool(owner in PERSON or peers & evidence)


def root_name_owner(declaration):
    target = declaration.target
    if not is_root_body_name(target['location'], target.get('path')):
        return None
    if declaration.owner_model:
        # Recognize DTO wrappers, but keep UserPreferences distinct from UserSummary.
        wrappers = {'create', 'update', 'read', 'summary', 'detail', 'details', 'request',
                    'response', 'input', 'output', 'dto', 'model', 'in', 'out'}
        words = [word for word in normalize(declaration.owner_model).split('_') if word not in wrappers]
        if words:
            return '_'.join(words)
    if target['location'] == 'response.body' and not str(target.get('status_code')).startswith('2'):
        return None
    segments = (target['api'].get('path') or '').rstrip('/').split('/')
    if re.fullmatch(r'\{[^{}/]+\}', segments[-1]):
        segments.pop()
    return segments[-1].lower() if segments else None


def uncertain_context(field, kind, names):
    """Known semantic candidates without enough role evidence remain unresolved."""
    if kind not in ('name', 'address', 'password', 'access_token'):
        return False
    key = normalize(field.name)
    parents = [normalize(t) for t in field.tokens[:-1] if isinstance(t, str)]
    owner = parents[-1] if parents else None
    peers = {normalize(k) for k in field.peers}
    aliases = {normalize(n) for n in names} & {normalize(n) for n in ALL_TYPES[kind]['aliases']}
    if kind == 'password':
        return any(key.endswith('_' + alias) for alias in aliases)
    if kind == 'access_token':
        return key == 'token' and bool(aliases)
    if owner in NONPERSON:
        return False
    if kind == 'name':
        owner = owner or field.root_name_owner
        return key == 'name' and key in aliases and owner not in NONPERSON and not person_context(owner, peers)
    if kind == 'address':
        return bool(aliases & {'address', 'addr'} and key in POSTAL_LINES | POSTAL_PARTS
                    and peers & POSTAL_LINES and peers & POSTAL_PARTS and not person_context(owner, peers))
    return False


def builtin(field, kind, names, hint, binding=False, *, contextual=False, declared=False):
    """Static field semantics; explicit bindings and formats remain authoritative. declared: a person named this
    field for this type (a saved field rule or a name added to a built-in rule), so the context checks that keep a
    built-in name from matching (a bare `name` outside a person, a nonperson owner) do not apply."""
    key = normalize(field.name)
    parents = [normalize(t) for t in field.tokens[:-1] if isinstance(t, str)]
    aliases = {normalize(n) for n in names}
    # Key match compares name_key (shared with log detection and the stream VRL: phoneNumber, phone_number,
    # phonenumber are one key). The word lists below (context) still compare normalize()'s words.
    alias_keys = {name_key(n) for n in names}
    path_aliases = {"_".join([*parents[-n:], key]) for n in (1, 2, 3)}
    person_at = max((i for i, k in enumerate(parents) if k in PERSON), default=-1)
    nonperson_at = max((i for i, k in enumerate(parents) if k in NONPERSON), default=-1)
    nonperson = nonperson_at > person_at
    owner = parents[-1] if parents else None
    if kind == 'name' and key == 'name' and contextual and owner is None:
        owner = field.root_name_owner
    peer_keys = {normalize(k) for k in field.peers}
    person = person_context(owner, peer_keys)
    financial = bool(set(parents) & {"refund", "payment", "settlement", "bank", "bank_account"} or
                     {normalize(k) for k in field.peers} & {"bank_code", "bank_name", "routing_number"})
    match = name_key(key) in alias_keys or bool({name_key(p) for p in path_aliases} & alias_keys)
    contextual_reason = None
    if contextual and not match:
        bases = aliases & {normalize(n) for n in ALL_TYPES[kind]['aliases']}
        if kind == 'name' and 'name' in bases and any(key == role + '_name' for role in PERSON):
            match, contextual_reason = True, 'QUALIFIED_KEY_MATCH'
        elif kind == 'phone' and any(key.endswith('_' + alias) and
                key[:-len(alias)-1] in CONTACT_QUALIFIERS for alias in bases):
            match, contextual_reason = True, 'QUALIFIED_KEY_MATCH'
        elif kind == 'password' and any(key == modifier + '_' + alias
                for modifier in PASSWORD_MODIFIERS for alias in bases):
            match, contextual_reason = True, 'QUALIFIED_KEY_MATCH'
        elif kind == 'address' and owner not in NONPERSON:
            postal = bool(bases & {'address', 'addr'} and peer_keys & POSTAL_LINES and peer_keys & POSTAL_PARTS) and person
            postal = postal or owner in bases and len(parents) > 1 and parents[-2] in PERSON
            if postal and key in POSTAL_LINES | POSTAL_PARTS:
                match, contextual_reason = True, 'POSTAL_ADDRESS_CONTEXT'
    if key == "value" and parents and name_key(parents[-1]) in alias_keys:
        match = True
    declared = declared and name_key(key) in alias_keys
    if kind == "account_number" and key == "number" and not financial and not declared:
        match = False
    if kind == "address" and {name_key(p) for p in parents} & alias_keys and key in (
            "street", "street_address", "road_name", "line1", "line2", "address_line1", "address_line2"):
        match = True
    if kind == "name" and not binding and not declared and (owner in NONPERSON or key == "name" and not person):
        match = False
    if (kind in ("address", "health", "biometric") and nonperson and not binding and not declared
            and contextual_reason != 'POSTAL_ADDRESS_CONTEXT'):
        match = False
    if kind == "access_token" and key == "authorization" and field.location.endswith(".header") and not declared:
        match = hint
    if kind == "session_cookie" and key in ("cookie", "set_cookie") and not declared:
        match = False
    if not (match or binding or hint):
        return []
    reasons = []
    if binding:
        reasons.append("APPROVED_FIELD_BINDING")
    if match:
        reasons.append(contextual_reason or "KEY_MATCH")
    if declared:
        reasons.append("USER_RULE")
    if hint:
        reasons.append("DECLARED_FORMAT")
    if person:
        reasons.append("PERSON_CONTEXT")
    if financial and kind == "account_number":
        reasons.append("FINANCIAL_CONTEXT")
    return reasons


def classify(declaration, cfg, analysis_date):
    """One static decision; no live clock, IO, samples or value validators."""
    api = declaration.target["api"]
    concrete = api["method"] not in (None, "*") and api["path"] is not None
    api_scope = f'{api["service"]}::{api["method"]} {api["path"]}'
    f = Field(declaration.target["location"], declaration.tokens, None, declaration.peers,
              root_name_owner=root_name_owner(declaration))

    def in_scope(rule):
        if not concrete and rule.get("api", "*") != "*":
            return False
        return scoped(rule, api_scope, f)

    result = {"target": copy.deepcopy(declaration.target), "schema": copy.deepcopy(declaration.schema),
              "sources": copy.deepcopy(declaration.sources), "state": "no_match", "matches": []}
    unsafe_name = any(safe_key(t) != str(t) for t in declaration.tokens if isinstance(t, str))
    if (not declaration.tokens and not FORMAT_TYPES.get(declaration.schema.get("format"))) or unsafe_name:
        if declaration.unresolved or unsafe_name:
            result["state"] = "unresolved"
        return result
    hint = FORMAT_TYPES.get(declaration.schema.get("format"))
    declared_type = declaration.schema.get('type')
    textual = declared_type is None or declared_type == 'string' or isinstance(declared_type, list) and 'string' in declared_type
    matches = {}
    uncertain = False

    def add(kind, reasons, rule):
        if not reasons:
            return
        found = matches.setdefault(kind, {"type_id": kind, "rule_refs": [], "reasons": [], "excluded": False})
        found["rule_refs"].append(rule["id"])
        found["reasons"].extend(reasons)

    for kind in cfg["enabled_types"]:
        if kind not in ALL_TYPES:
            continue
        rule = rulebook.default_rule(kind, ALL_TYPES[kind], cfg)
        if rule["enabled"] and in_scope(rule):
            contextual = textual and (kind != 'password' or declaration.schema.get('format') in (None, 'password'))
            # a name a person added to the built-in rule is theirs; the bundled names keep their context checks
            added = rule["modified"] and name_key(f.name) in (
                {name_key(n) for n in rule["names"]} - {name_key(n) for n in ALL_TYPES[kind]["aliases"]})
            reasons = builtin(f, kind, rule["names"], hint == kind, contextual=contextual, declared=added)
            add(kind, reasons, rule)
            if contextual and not reasons:
                uncertain = uncertain or uncertain_context(f, kind, rule['names'])
    approved = False
    for rule in rulebook.user_rules(cfg):
        kind = rule["type"]
        if kind not in cfg["enabled_types"] or not rule.get("enabled", True) or not in_scope(rule):
            continue
        if rule["mode"] == "value":
            continue  # no value: do not match schema.pattern/example/default
        if rule["mode"] == "field" and name_key(f.name) not in {name_key(n) for n in rule["names"]}:
            continue
        if kind in ALL_TYPES:
            reasons = builtin(f, kind, rule["names"], False, binding=rule["mode"] == "path",
                              declared=rule["mode"] == "field")
        else:
            reasons = ["APPROVED_FIELD_BINDING"] if rule["mode"] == "path" else ["KEY_MATCH", "USER_RULE"]
        add(kind, reasons, rule)
        approved = approved or bool(reasons)
    for kind, match in matches.items():
        exception = next((e for e in cfg["exceptions"] if e["type"] == kind and in_scope(e)
                          and e["expires"] >= analysis_date.isoformat()), None)
        if exception:
            match["excluded"] = True
            match["exception"] = copy.deepcopy(exception)
            match["reasons"].append("EXCEPTION_APPLIED")
        match["reasons"] = sorted(set(match["reasons"]))
        match["rule_refs"] = sorted(set(match["rule_refs"]))
        result["matches"].append(match)
    # A rule a person saved for this field name or path decides it even when the field's own declaration could not be
    # read (an unknown value type): the person has said what the field is. Built-in names alone stay unresolved there.
    if declaration.unresolved and not approved:
        result["state"] = "unresolved"
    elif matches:
        result["state"] = "excluded" if all(m["excluded"] for m in matches.values()) else "detected"
    elif uncertain:
        result["state"] = "unresolved"
    return result
