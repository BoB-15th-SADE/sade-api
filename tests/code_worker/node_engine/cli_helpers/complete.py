"""Fill every documentation slot of a source-derived OpenAPI document, and label where each value came from.

The evidence spec (openapi/) is left untouched. This produces the reader-facing spec (openapi-complete/):
- values already backed by source keep their origin (code, javadoc, annotation, config);
- empty slots get a derived value (from names, types, paths), marked x-sade-*-origin: derived / generated;
- slots the source cannot decide stay marked x-sade-unknown, with a sentence saying so, never an invented fact.
Every operation gets x-sade-completeness counts so a reviewer can see how much is confirmed.
"""
import copy
import re

METHODS = ('get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'trace')
VERB = {'get': 'Get', 'post': 'Create', 'put': 'Replace', 'patch': 'Update', 'delete': 'Delete', 'head': 'Check', 'options': 'Describe'}


def words(name):
    name = re.sub(r'[^A-Za-z0-9]+', ' ', name or '')
    name = re.sub(r'([a-z0-9])([A-Z])', r'\1 \2', name)
    return ' '.join(name.split()).lower()


def ident(name):
    parts = re.findall(r'[A-Za-z0-9]+', name or '')
    if not parts: return 'operation'
    out = parts[0][:1].lower() + parts[0][1:] + ''.join(p[:1].upper() + p[1:] for p in parts[1:])
    return out if not out[0].isdigit() else 'op' + out


def handler_name(op):
    if op.get('x-sade-operation-name'): return op['x-sade-operation-name']
    h = op.get('x-sade-handler') or ''
    last = re.split(r'[.\s)(*]+', h.strip(').'))
    last = [x for x in last if x and not x.startswith('func')]
    return last[-1] if last else ''


def resource_of(path):
    segs = [s for s in path.split('/') if s and not s.startswith('{') and not re.fullmatch(r'(api|v\d+|rest|public|internal|admin)', s, re.I)]
    return segs[-1] if segs else 'resource'


def example_for(schema, name=''):
    """A format-correct example value; plausibility only, never a claim about real data."""
    if not isinstance(schema, dict): return None
    if 'enum' in schema and schema['enum']: return schema['enum'][0]
    t, fmt, n = schema.get('type'), schema.get('format'), (name or '').lower()
    if isinstance(t, list): t = next((x for x in t if x != 'null'), None)
    if t == 'string':
        if fmt == 'uuid': return '3fa85f64-5717-4562-b3fc-2c963f66afa6'
        if fmt == 'date-time': return '2026-01-01T09:00:00Z'
        if fmt == 'date': return '2026-01-01'
        if fmt == 'time': return '09:00:00'
        if fmt == 'email' or 'email' in n: return 'user@example.com'
        if fmt in ('uri', 'url') or n.endswith('url') or n.endswith('uri'): return 'https://example.com/resource'
        if fmt in ('binary', 'byte'): return None
        if fmt == 'duration': return 'PT1H'
        if 'phone' in n: return '+82-10-0000-0000'
        if n.endswith('id') or n == 'id': return 'id-123'
        if 'name' in n: return 'Sample name'
        if 'password' in n or 'secret' in n or 'token' in n: return '********'
        if 'status' in n or 'type' in n or 'code' in n: return 'ACTIVE'
        lo = schema.get('minLength') or 0
        base = 'string' if not n else words(name).replace(' ', '-')
        return base if len(base) >= lo else base + 'x' * (lo - len(base))
    if t == 'integer':
        lo = schema.get('minimum', schema.get('exclusiveMinimum', 0) + 1 if 'exclusiveMinimum' in schema else 1)
        return int(lo) if isinstance(lo, (int, float)) else 1
    if t == 'number':
        lo = schema.get('minimum', 1.5)
        return lo if isinstance(lo, (int, float)) else 1.5
    if t == 'boolean': return True
    return None


class Completer:
    def __init__(self, spec):
        self.spec = copy.deepcopy(spec)
        self.schemas = (self.spec.get('components') or {}).get('schemas') or {}
        self.filled_components = set()

    # ---------- schemas ----------
    def fill_schema(self, schema, name, stats, depth=0):
        if not isinstance(schema, dict) or depth > 25: return
        if '$ref' in schema:
            target = schema['$ref'].rsplit('/', 1)[-1]
            if target in self.schemas and target not in self.filled_components:
                self.filled_components.add(target)
                self.fill_schema(self.schemas[target], target, {}, depth + 1)
            return
        for key in ('allOf', 'anyOf', 'oneOf'):
            for sub in schema.get(key) or []: self.fill_schema(sub, name, stats, depth + 1)
        if schema.get('x-sade-unknown'):
            schema.setdefault('description', 'Not determinable from source (' + str(schema['x-sade-unknown']) + ').')
            schema.setdefault('x-sade-description-origin', 'unknown-marker')
        props = schema.get('properties') or {}
        for pname, prop in props.items():
            if not isinstance(prop, dict): continue
            target = prop
            if 'description' not in prop:
                prop['description'] = words(pname).capitalize() + '.'
                prop['x-sade-description-origin'] = 'name-derived'
            if 'example' not in prop and '$ref' not in prop and 'allOf' not in prop:
                ex = example_for(prop, pname)
                if ex is not None:
                    prop['example'] = ex; prop['x-sade-example-origin'] = 'generated'
            self.fill_schema(target, pname, stats, depth + 1)
        if schema.get('type') == 'array' and isinstance(schema.get('items'), dict):
            self.fill_schema(schema['items'], name, stats, depth + 1)
        if isinstance(schema.get('additionalProperties'), dict):
            self.fill_schema(schema['additionalProperties'], name, stats, depth + 1)
        if not props and 'type' not in schema and not any(k in schema for k in ('$ref', 'allOf', 'anyOf', 'oneOf', 'enum', 'x-sade-unknown')):
            schema['description'] = schema.get('description') or 'Schema not determinable from source.'
            schema['x-sade-unknown'] = schema.get('x-sade-unknown') or 'empty-schema'

    # ---------- operations ----------
    def run(self):
        spec = self.spec
        info = spec.setdefault('info', {})
        info.setdefault('description', 'API specification generated from source code by SADE CodeScan. '
                        'Values carry x-sade-*-origin labels: source (from code), javadoc/annotation (developer documentation), '
                        'derived/generated (filled by naming or type rules), unknown (not determinable from source).')
        if not spec.get('servers'):
            spec['servers'] = [{'url': '/', 'description': 'Base URL not found in source (context path / gateway prefix unknown).',
                                'x-sade-origin': 'default'}]
        seen_ids, total = set(), {}
        tags = {}
        for path, item in spec.get('paths', {}).items():
            for method in METHODS:
                op = item.get(method)
                if not isinstance(op, dict): continue
                stats = {}
                self.fill_operation(path, method, op, stats, seen_ids)
                for t in op.get('tags') or []: tags.setdefault(t, op.get('x-sade-tag-origin', 'derived'))
                op['x-sade-completeness'] = self.measure(op)
                stats = op['x-sade-completeness']
                for k, v in stats.items():
                    if k != 'confirmed_ratio': total[k] = total.get(k, 0) + v
        for name, schema in list(self.schemas.items()):
            if name not in self.filled_components:
                self.filled_components.add(name)
                self.fill_schema(schema, name, {}, 0)
            if 'description' not in schema:
                schema['description'] = words(name).capitalize() + ' object.'
                schema['x-sade-description-origin'] = 'name-derived'
        spec['tags'] = [{'name': t, 'description': 'Operations grouped by ' + ('source annotation' if o == 'openapi-annotation' else 'handler class / path') + '.',
                         'x-sade-origin': o} for t, o in sorted(tags.items())]
        denominator = sum(total.values()) or 1
        total['confirmed_ratio'] = round((total.get('from_code', 0) + total.get('from_docs', 0)) / denominator, 3)
        info['x-sade-completeness'] = total
        return spec

    def fill_operation(self, path, method, op, stats, seen_ids):
        def count(key): stats[key] = stats.get(key, 0) + 1
        hname = handler_name(op)
        if op.get('x-sade-documentation-origin'): count('documented')
        if 'x-sade-id' not in op: op['x-sade-id'] = op.get('operationId')
        oid = ident(hname) if hname else ident(VERB.get(method, method) + ' ' + resource_of(path))
        base, n = oid, 2
        while oid in seen_ids: oid = f'{base}{n}'; n += 1
        seen_ids.add(oid); op['operationId'] = oid
        if not op.get('summary'):
            op['summary'] = (words(hname).capitalize() if hname else VERB.get(method, method.upper()) + ' ' + words(resource_of(path)))
            op['x-sade-documentation-origin'] = 'name-derived'; count('derived')
        if not op.get('description'):
            src = op.get('x-sade-source') or {}
            where = f" in {src.get('file')}:{src.get('line')}" if src.get('file') else ''
            op['description'] = f"{method.upper()} {path} is handled by {op.get('x-sade-handler') or 'an unresolved handler'}{where}. " \
                                 "Summary and field descriptions marked name-derived were generated from identifiers."
            op['x-sade-description-origin'] = 'derived'
        if not op.get('tags'):
            op['tags'] = [words(resource_of(path)).title().replace(' ', '')]
            op['x-sade-tag-origin'] = 'path-derived'
        for p in op.get('parameters') or []:
            if 'description' not in p:
                kind = {'path': 'Path parameter', 'query': 'Query parameter', 'header': 'Request header', 'cookie': 'Cookie'}.get(p.get('in'), 'Parameter')
                p['description'] = f"{kind} `{p.get('name')}`" + (' (' + words(p.get('name')) + ').' if p.get('name') else '.')
                p['x-sade-description-origin'] = 'name-derived'; count('derived')
            else:
                count('documented')
            schema = p.setdefault('schema', {'type': 'string'})
            if p.get('x-sade-type-status') == 'unrefined-path-placeholder' or schema.get('x-sade-type-status') == 'unrefined-path-placeholder':
                count('unknown')
            if 'example' not in p:
                ex = example_for(schema, p.get('name', ''))
                if ex is not None: p['example'] = ex; p['x-sade-example-origin'] = 'generated'
        body = op.get('requestBody')
        if body:
            body.setdefault('description', 'Request body declared by the handler.' if body.get('required') is not None else 'Request body read by the handler.')
            for media in (body.get('content') or {}).values():
                self.fill_schema(media.get('schema'), 'body', stats)
        for status, resp in (op.get('responses') or {}).items():
            if not resp.get('description'): resp['description'] = 'Response ' + status + '.'
            for media in (resp.get('content') or {}).values():
                self.fill_schema(media.get('schema'), 'response', stats)
            if resp.get('x-sade-unknown'): count('unknown')
        if 'security' not in op:
            op['x-sade-security-status'] = 'no access control declared in source for this operation (not proof that none exists)'
        if any(s.get('x-sade-unknown') for s in self._schemas_in(op)):
            count('unknown')

    DOC_ORIGINS = ('javadoc', 'kdoc', 'openapi-annotation', 'comment', 'go-doc-comment', 'docstring', 'jsdoc', 'xml-doc',
                   'decorator-argument', 'framework-argument')

    def measure(self, op):
        """Count slots by origin: from_code (types, statuses, names read from source), from_docs (developer-written text),
        derived (filled by naming/type rules), unknown (not determinable from source)."""
        c = {'from_code': 0, 'from_docs': 0, 'derived': 0, 'unknown': 0}
        def doc(origin): c['from_docs' if origin in self.DOC_ORIGINS else 'derived'] += 1
        doc(op.get('x-sade-documentation-origin', 'derived'))
        for p in op.get('parameters') or []:
            unrefined = (p.get('schema') or {}).get('x-sade-type-status') == 'unrefined-path-placeholder' or p.get('x-sade-type-status') == 'unrefined-path-placeholder'
            c['unknown' if unrefined else 'from_code'] += 1
            doc(p.get('x-sade-description-origin', 'derived' if p.get('description') else 'derived'))
        seen = set()
        def walk(schema, depth=0):
            if not isinstance(schema, dict) or depth > 30: return
            ref = schema.get('$ref')
            if ref:
                name = ref.rsplit('/', 1)[-1]
                if name in seen: return
                seen.add(name); walk(self.schemas.get(name), depth + 1); return
            for key in ('allOf', 'anyOf', 'oneOf'):
                for sub in schema.get(key) or []: walk(sub, depth + 1)
            if schema.get('x-sade-unknown'): c['unknown'] += 1
            for pname, prop in (schema.get('properties') or {}).items():
                if not isinstance(prop, dict): continue
                if not prop.get('x-sade-unknown'): c['from_code'] += 1
                doc(prop.get('x-sade-description-origin', 'source'))
                walk(prop, depth + 1)
            if isinstance(schema.get('items'), dict): walk(schema['items'], depth + 1)
            if isinstance(schema.get('additionalProperties'), dict): walk(schema['additionalProperties'], depth + 1)
        for media in ((op.get('requestBody') or {}).get('content') or {}).values(): walk(media.get('schema'))
        for status, resp in (op.get('responses') or {}).items():
            if resp.get('x-sade-unknown'): c['unknown'] += 1
            else: c['from_code'] += 1
            for media in (resp.get('content') or {}).values(): walk(media.get('schema'))
        total = sum(c.values()) or 1
        c['confirmed_ratio'] = round((c['from_code'] + c['from_docs']) / total, 3)
        return c

    def _schemas_in(self, op):
        out = []
        for media in ((op.get('requestBody') or {}).get('content') or {}).values(): out.append(media.get('schema') or {})
        for resp in (op.get('responses') or {}).values():
            for media in (resp.get('content') or {}).values(): out.append(media.get('schema') or {})
        return [s for s in out if isinstance(s, dict)]


def complete_spec(spec):
    return Completer(spec).run()
