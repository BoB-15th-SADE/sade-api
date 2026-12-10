"""TypeScript types, DTO classes, ORM models and validation-library schemas -> OpenAPI 3.1 JSON Schema.

Sources read (never executed): TS interfaces / type aliases / classes / enums, class-validator, class-transformer and
@nestjs/swagger property decorators, @nestjs/mapped-types helpers, TypeORM / sequelize-typescript / @nestjs/mongoose
decorators, mongoose.Schema({...}) definitions, Sequelize define / Model.init attributes, schema.prisma models, and
Joi / zod / yup / express-validator chains. Named source types become components; unknowns are marked x-sade-unknown.
"""
import copy
import re

from .node_index import text, string_value, param_patterns, CLASS_TYPES
from .node_eval import (Val, Ctx, Const, ObjV, ArrV, FuncV, ModuleV, ExtV, ClassV, CallV, MemberV)

PREDEFINED = {'string': {'type': 'string'}, 'number': {'type': 'number'}, 'boolean': {'type': 'boolean'},
              'bigint': {'type': 'integer', 'format': 'int64'}, 'object': {'type': 'object'}, 'symbol': {'type': 'string'},
              'null': {'type': 'null'}}
WELL_KNOWN = {
    'String': {'type': 'string'}, 'Number': {'type': 'number'}, 'Boolean': {'type': 'boolean'},
    'Date': {'type': 'string', 'format': 'date-time'}, 'Buffer': {'type': 'string', 'format': 'binary'},
    'Blob': {'type': 'string', 'format': 'binary'}, 'File': {'type': 'string', 'format': 'binary'},
    'Readable': {'type': 'string', 'format': 'binary'}, 'ReadStream': {'type': 'string', 'format': 'binary'},
    'StreamableFile': {'type': 'string', 'format': 'binary'}, 'Uint8Array': {'type': 'string', 'format': 'binary'},
    'ObjectId': {'type': 'string', 'pattern': '^[0-9a-fA-F]{24}$'}, 'ObjectID': {'type': 'string', 'pattern': '^[0-9a-fA-F]{24}$'},
    'Decimal': {'type': 'string', 'format': 'decimal'}, 'Decimal128': {'type': 'string', 'format': 'decimal'},
    'JSON': {}, 'JsonValue': {}, 'Json': {}, 'Object': {'type': 'object'}, 'RegExp': {'type': 'string'}, 'URL': {'type': 'string', 'format': 'uri'},
}
PASS_THROUGH = {'Promise', 'Observable', 'Awaited', 'Readonly', 'NonNullable', 'PromiseLike', 'Ref', 'Partial', 'Required',
                'HydratedDocument', 'Document', 'LeanDocument', 'Typed', 'WithId', 'FlattenMaps', 'Require_id', 'DeepPartial'}
ARRAYS = {'Array', 'ReadonlyArray', 'Set', 'ReadonlySet', 'Iterable', 'AsyncIterable', 'Collection'}
MAPS = {'Record', 'Map', 'ReadonlyMap', 'Dictionary', 'Partial'}
OBJECT_ID = {'type': 'string', 'pattern': '^[0-9a-fA-F]{24}$'}
DATA_TYPES = {  # Sequelize DataTypes / sequelize-typescript DataType
    'STRING': {'type': 'string'}, 'TEXT': {'type': 'string'}, 'CHAR': {'type': 'string'}, 'CITEXT': {'type': 'string'},
    'UUID': {'type': 'string', 'format': 'uuid'}, 'UUIDV4': {'type': 'string', 'format': 'uuid'}, 'UUIDV1': {'type': 'string', 'format': 'uuid'},
    'DATE': {'type': 'string', 'format': 'date-time'}, 'DATEONLY': {'type': 'string', 'format': 'date'}, 'TIME': {'type': 'string', 'format': 'time'},
    'NOW': {'type': 'string', 'format': 'date-time'},
    'INTEGER': {'type': 'integer', 'format': 'int32'}, 'SMALLINT': {'type': 'integer', 'format': 'int32'}, 'TINYINT': {'type': 'integer', 'format': 'int32'},
    'MEDIUMINT': {'type': 'integer', 'format': 'int32'}, 'BIGINT': {'type': 'integer', 'format': 'int64'},
    'FLOAT': {'type': 'number', 'format': 'float'}, 'REAL': {'type': 'number'}, 'DOUBLE': {'type': 'number', 'format': 'double'},
    'DECIMAL': {'type': 'number'}, 'NUMBER': {'type': 'number'}, 'BOOLEAN': {'type': 'boolean'},
    'JSON': {}, 'JSONB': {}, 'BLOB': {'type': 'string', 'format': 'binary'}, 'VIRTUAL': {},
    'INET': {'type': 'string'}, 'CIDR': {'type': 'string'}, 'MACADDR': {'type': 'string'},
}
MONGOOSE_TYPES = {'String': {'type': 'string'}, 'Number': {'type': 'number'}, 'Boolean': {'type': 'boolean'},
                  'Date': {'type': 'string', 'format': 'date-time'}, 'Buffer': {'type': 'string', 'format': 'binary'},
                  'ObjectId': OBJECT_ID, 'Mixed': {}, 'Decimal128': {'type': 'string', 'format': 'decimal'},
                  'Map': {'type': 'object'}, 'UUID': {'type': 'string', 'format': 'uuid'}, 'BigInt': {'type': 'integer', 'format': 'int64'},
                  'Array': {'type': 'array', 'items': {}}, 'Object': {'type': 'object'}, 'Schema.Types.Mixed': {}}
PRISMA_TYPES = {'String': {'type': 'string'}, 'Int': {'type': 'integer', 'format': 'int32'}, 'BigInt': {'type': 'integer', 'format': 'int64'},
                'Float': {'type': 'number', 'format': 'double'}, 'Decimal': {'type': 'string', 'format': 'decimal'},
                'Boolean': {'type': 'boolean'}, 'DateTime': {'type': 'string', 'format': 'date-time'}, 'Json': {},
                'Bytes': {'type': 'string', 'format': 'byte'}}
VALIDATOR_LIBS = {'joi': 'joi', '@hapi/joi': 'joi', 'joi-browser': 'joi', 'celebrate': 'joi', 'zod': 'zod', 'yup': 'yup',
                  'express-validator': 'express-validator', 'express-validator/check': 'express-validator', 'class-validator': 'class-validator'}

ZOD_CONSTRUCTORS = {
    'string', 'number', 'bigint', 'boolean', 'date', 'any', 'unknown', 'null', 'object', 'strictObject',
    'looseObject', 'array', 'enum', 'nativeEnum', 'literal', 'union', 'discriminatedUnion', 'record', 'int',
    'email', 'url', 'uuid', 'uuidv4', 'uuidv6', 'uuidv7', 'guid', 'cuid', 'cuid2', 'ulid', 'nanoid',
    'iso.datetime', 'iso.date', 'iso.time', 'iso.duration', 'lazy', 'preprocess', 'pipe', 'transform',
    'coerce.string', 'coerce.number', 'coerce.boolean', 'coerce.bigint', 'coerce.date',
}


# base classes of packages that add no data members to a DTO / entity
# decorator packages that never register class-validator metadata: a property carrying only these is stripped by
# ValidationPipe({ whitelist: true }); a decorator from anywhere else (class-validator, a local or custom one) may register it
NON_VALIDATOR_MODULES = {'class-transformer', '@nestjs/swagger', '@nestjs/graphql', 'typeorm', '@nestjs/mongoose', 'mongoose',
                         'sequelize-typescript', '@mikro-orm/core'}
FIELDLESS_BASES = {'Document', 'Model', 'BaseEntity', 'AggregateRoot', 'Error', 'Object', 'EventEmitter'}


def unknown(reason, description=None):
    return {'x-sade-unknown': reason, 'description': description or ('Not determinable from source: ' + reason + '.')}


def sanitize(node, depth=0):
    """Final JSON Schema hygiene: unique type lists, no internal markers."""
    if depth > 60: return node
    if isinstance(node, dict):
        t = node.get('type')
        if isinstance(t, list):
            u = list(dict.fromkeys(t))
            node['type'] = u[0] if len(u) == 1 else u
        node.pop('x-required', None)
        node.pop('x-sade-void', None)
        if isinstance(node.get('required'), list):
            node['required'] = list(dict.fromkeys(node['required']))
            if not node['required']: node.pop('required')
        if isinstance(node.get('enum'), list):
            out = []
            for v in node['enum']:
                if v not in out: out.append(v)
            node['enum'] = out
        for v in node.values(): sanitize(v, depth + 1)
    elif isinstance(node, list):
        for v in node: sanitize(v, depth + 1)
    return node


def decorator_parts(dec, src):
    """decorator node -> (name, [arg nodes])"""
    inner = dec.named_children[0] if dec.named_children else None
    if inner is None: return '', []
    if inner.type == 'call_expression':
        fn = inner.child_by_field_name('function')
        args = inner.child_by_field_name('arguments')
        name = text(fn, src).rsplit('.', 1)[-1]
        return name, [c for c in (args.named_children if args is not None else []) if c.type != 'comment']
    return text(inner, src).rsplit('.', 1)[-1], []


def decorators_of(node):
    """Decorators attached to a class / member / parameter node (TS grammar places method decorators before the method)."""
    out = [c for c in node.children if c.type == 'decorator']
    if node.type == 'method_definition' or node.type in CLASS_TYPES:
        prev = node.prev_sibling
        while prev is not None and prev.type in ('decorator', 'comment'):
            if prev.type == 'decorator': out.insert(0, prev)
            prev = prev.prev_sibling
    if node.type in CLASS_TYPES and node.parent is not None and node.parent.type == 'export_statement':
        out = [c for c in node.parent.children if c.type == 'decorator'] + out
    return out


def merge_object(schemas):
    props, required, out = {}, [], {'type': 'object'}
    for s in schemas:
        for k, v in (s.get('properties') or {}).items():
            props[k] = v
        for r in s.get('required') or []:
            if r not in required: required.append(r)
    out['properties'] = props
    if required: out['required'] = required
    return out


def nullable(schema):
    if not schema: return schema
    if '$ref' in schema or 'allOf' in schema or 'anyOf' in schema:
        return {'anyOf': [schema, {'type': 'null'}]}
    t = schema.get('type')
    if t == 'null': return schema
    if isinstance(t, str): return {**schema, 'type': [t, 'null']}
    if isinstance(t, list) and 'null' not in t: return {**schema, 'type': t + ['null']}
    if 'enum' in schema and None not in schema['enum']: return {**schema, 'enum': schema['enum'] + [None]}
    return schema


class TypeEnvironment(dict):
    """Schemas plus original type arguments for source-sensitive key resolution."""
    def __init__(self, schemas, sources):
        super().__init__(schemas)
        self.sources = sources


class NodeSchemas:
    def __init__(self, index, evaluator):
        self.ix = index
        self.ev = evaluator
        self.components = {}
        self.names = {}             # (rel, node id) / ('prisma', name) / ('model', key) -> component name
        self.building = set()
        self.augmented_interfaces = None
        self.prisma_models, self.prisma_enums = {}, {}
        self.prisma_files = {}
        self._parse_prisma()
        self.model_registry = None
        self.mongoose_registry = None
        self.mongoose_models = {}
        self.validated = {}         # (rel, class node id) -> {property: decorator names that may register class-validator metadata} | None

    # ---------- components ----------
    def component_name(self, name, key):
        if key in self.names: return self.names[key]
        base = re.sub(r'[^A-Za-z0-9._-]', '_', name or 'Anonymous') or 'Anonymous'
        cand, n = base, 2
        used = set(self.names.values())
        while cand in used:
            cand = f'{base}{n}'; n += 1
        self.names[key] = cand
        return cand

    def ref(self, name):
        return {'$ref': '#/components/schemas/' + name}

    def deref(self, schema, depth=0):
        while isinstance(schema, dict) and '$ref' in schema and depth < 20:
            name = schema['$ref'].rsplit('/', 1)[-1]
            schema = self.components.get(name, {})
            depth += 1
        if isinstance(schema, dict) and 'allOf' in schema and 'properties' not in schema and depth < 20:
            parts = [self.deref(s, depth + 1) for s in schema['allOf']]
            if all(isinstance(p, dict) and (p.get('type') == 'object' or 'properties' in p) for p in parts):
                return merge_object(parts)
        return schema if isinstance(schema, dict) else {}

    # ---------- declarations ----------
    def find_type(self, f, at, name):
        """Type name visible at node -> (decl node, file) | ('external', module, name) | None."""
        b = self.ix.lookup(f, at, name) if at is not None else self.ix.top_decl(f, name)
        if b is None:
            b = self.ix.top_decl(f, name)
        seen = 0
        while b is not None and seen < 10:
            seen += 1
            if b.kind == 'decl':
                return b.node, b.file
            if b.kind == 'import':
                target = self.ix.resolve_module(b.file.rel, b.spec)
                if target is None: return ('external', b.spec, b.imported)
                tf = self.ix.files[target]
                found = self.export_decl(tf, b.imported if b.imported not in ('cjs',) else 'default', set())
                if found is None: return None
                return found
            if b.kind == 'var':
                return b.node, b.file
            return None
        return None

    def export_decl(self, tf, name, seen):
        if (tf.rel, name) in seen: return None
        seen.add((tf.rel, name))
        e = tf.es_exports.get(name)
        if e is not None:
            if e[0] == 'local':
                b = self.ix.scope_names(tf, tf.root).get(e[1])
                if b is None: return None
                if b.kind == 'decl': return b.node, tf
                if b.kind == 'var': return b.node, tf
                if b.kind == 'import':
                    target = self.ix.resolve_module(tf.rel, b.spec)
                    if target is None: return ('external', b.spec, b.imported)
                    return self.export_decl(self.ix.files[target], b.imported, seen)
                return None
            if e[0] == 'node':
                return e[1], tf
            if e[0] == 'reexport':
                target = self.ix.resolve_module(tf.rel, e[1])
                if target is None: return ('external', e[1], e[2])
                return self.export_decl(self.ix.files[target], e[2], seen)
        b = self.ix.scope_names(tf, tf.root).get(name)
        if b is not None and b.kind == 'decl' and name != 'default': return b.node, tf
        for spec in tf.star_exports:
            target = self.ix.resolve_module(tf.rel, spec)
            if target is not None:
                r = self.export_decl(self.ix.files[target], name, seen)
                if r is not None: return r
        return None

    # ---------- TypeScript types ----------
    def ts(self, t, f, tv=None, depth=0):
        tv = tv or {}
        if t is None: return unknown('no-type-annotation', 'No type is declared in source.')
        if depth > 14: return {'type': 'object', 'x-sade-unknown': 'type-depth-limit', 'description': 'Type nesting too deep to expand.'}
        tt = t.type
        src = f.src
        if tt in ('type_annotation', 'parenthesized_type', 'readonly_type', 'opting_type_annotation', 'omitting_type_annotation',
                  'asserts_annotation', 'type_predicate_annotation'):
            inner = [c for c in t.named_children]
            return self.ts(inner[-1] if inner else None, f, tv, depth + 1)
        if tt == 'predefined_type':
            name = text(t, src)
            if name in PREDEFINED: return dict(PREDEFINED[name])
            if name in ('any', 'unknown'): return unknown('dynamic-type-' + name, 'Declared as `' + name + '`; shape not determinable from source.')
            if name in ('void', 'undefined', 'never'): return {'x-sade-void': True}
            return {}
        if tt == 'type_identifier':
            name = text(t, src)
            if name in tv: return copy.deepcopy(tv[name])
            return self.named(name, f, t, [], tv, depth)
        if tt == 'nested_type_identifier':
            full = text(t, src).replace(' ', '')
            last = full.rsplit('.', 1)[-1]
            if full.endswith('Multer.File'): return {'type': 'string', 'format': 'binary'}
            if last in ('ObjectId', 'ObjectID'): return dict(OBJECT_ID)
            if last in WELL_KNOWN: return dict(WELL_KNOWN[last])
            mod = full.split('.', 1)[0]
            b = self.ix.lookup(f, t, mod)
            if b is not None and b.kind == 'import' and b.imported in ('*', 'cjs', 'default'):
                target = self.ix.resolve_module(f.rel, b.spec)
                if target is not None:
                    found = self.export_decl(self.ix.files[target], last, set())
                    if found is not None and found[0] != 'external':
                        return self.decl_schema(found[0], found[1], [], tv, depth + 1, last)
            return {'type': 'object', 'x-sade-unknown': 'external-type ' + full, 'description': 'Type ' + full + ' is declared outside the scanned source.'}
        if tt == 'generic_type':
            name_node = t.child_by_field_name('name')
            targs = t.child_by_field_name('type_arguments')
            args = [c for c in (targs.named_children if targs is not None else []) if c.type != 'comment']
            name = text(name_node, src).replace(' ', '')
            return self.generic(name, args, f, t, tv, depth)
        if tt == 'array_type':
            return {'type': 'array', 'items': self.ts(t.named_children[0], f, tv, depth + 1)}
        if tt == 'tuple_type':
            items = [self.ts(c, f, tv, depth + 1) for c in t.named_children]
            return {'type': 'array', 'prefixItems': items, 'minItems': len(items), 'maxItems': len(items)} if items else {'type': 'array'}
        if tt in ('optional_type', 'rest_type'):
            return self.ts(t.named_children[0] if t.named_children else None, f, tv, depth + 1)
        if tt == 'union_type':
            return self.union(self.flatten(t, 'union_type'), f, tv, depth)
        if tt == 'intersection_type':
            parts = [self.ts(c, f, tv, depth + 1) for c in self.flatten(t, 'intersection_type')]
            parts = [p for p in parts if p and not p.get('x-sade-void')]
            known = [p for p in parts if not str(p.get('x-sade-unknown', '')).startswith('external-type')]
            if known and len(known) < len(parts) and all(re.search(r'\b(Document|Model|Base\w*|Timestamps?)\b', str(p.get('x-sade-unknown', '')))
                                                          for p in parts if p not in known):
                parts = known        # `User & Document`: framework base types add no declared fields
            if len(parts) == 1: return parts[0]
            return {'allOf': parts}
        if tt == 'literal_type':
            c = t.named_children[0] if t.named_children else None
            if c is None: return {}
            if c.type == 'string': return {'type': 'string', 'enum': [string_value(c, src)]}
            if c.type == 'number':
                try: v = int(text(c, src))
                except ValueError: v = float(text(c, src))
                return {'type': 'integer' if isinstance(v, int) else 'number', 'enum': [v]}
            if c.type in ('true', 'false'): return {'type': 'boolean', 'enum': [c.type == 'true']}
            if c.type in ('null',): return {'type': 'null'}
            if c.type in ('undefined',): return {'x-sade-void': True}
            if c.type == 'unary_expression':
                try: return {'type': 'number', 'enum': [float(text(c, src))]}
                except ValueError: return {'type': 'number'}
            return {}
        if tt == 'object_type':
            return self.members_schema(t, f, tv, depth)
        if tt == 'template_literal_type':
            return {'type': 'string'}
        if tt == 'type_query':
            target = t.named_children[0] if t.named_children else None
            if target is None: return unknown('typeof')
            val = self.ev.ev(target, Ctx(f, {}))
            return self.value_schema(val, depth + 1)
        if tt == 'lookup_type':
            base, key = t.named_children[0], t.named_children[-1]
            bs = self.deref(self.ts(base, f, tv, depth + 1))
            if key.type == 'predefined_type' and text(key, src) == 'number' and bs.get('type') == 'array': return bs.get('items') or {}
            keys = self.index_keys(key, f, tv, depth + 1)
            props = bs.get('properties') or {}
            # Read literal keys before schema conversion can discard undefined/void alternatives.
            if keys and all(isinstance(k, str) and k in props for k in keys):
                schemas = []
                for k in keys:
                    if props[k] not in schemas: schemas.append(copy.deepcopy(props[k]))
                return schemas[0] if len(schemas) == 1 else {'anyOf': schemas}
            return unknown('indexed-access-type', 'Indexed access type ' + text(t, src)[:80] + ' not resolved.')
        if tt == 'index_type_query':
            bs = self.deref(self.ts(t.named_children[0], f, tv, depth + 1))
            if bs.get('properties'): return {'type': 'string', 'enum': sorted(bs['properties'])}
            return {'type': 'string'}
        if tt in ('function_type', 'constructor_type'):
            return unknown('function-type')
        return unknown('type-syntax ' + tt, 'Type expression `' + text(t, src)[:80] + '` is not modelled.')

    def index_keys(self, t, f, tv, depth):
        """Finite string keys from source aliases; schema conversion erases void alternatives."""
        if t is None or depth > 14: return None
        children = [c for c in t.named_children if c.type != 'comment']
        if t.type == 'literal_type' and children:
            key = string_value(children[0], f.src)
            return [key] if isinstance(key, str) else None
        if t.type == 'parenthesized_type' and len(children) == 1:
            return self.index_keys(children[0], f, tv, depth + 1)
        if t.type == 'index_type_query' and len(children) == 1:
            return self.declared_keys(children[0], f, tv, depth + 1)
        if t.type == 'union_type':
            out = []
            for child in children:
                keys = self.index_keys(child, f, tv, depth + 1)
                if not keys: return None
                out += keys
            return list(dict.fromkeys(out)) or None
        if t.type == 'type_identifier':
            name = text(t, f.src)
            if name in tv:
                bound = tv.sources.get(name) if isinstance(tv, TypeEnvironment) else None
                return self.index_keys(bound[0], bound[1], bound[2], depth + 1) if bound else None
            found = self.find_type(f, t, name)
            if found is not None and found[0] != 'external':
                node, df = found
                if node.type == 'type_alias_declaration' and node.child_by_field_name('type_parameters') is None:
                    return self.index_keys(node.child_by_field_name('value'), df, {}, depth + 1)
        return None

    def declared_keys(self, t, f, tv, depth):
        """Closed source object keys; merged schemas can lose open index signatures."""
        if t is None or depth > 14: return None
        children = [c for c in t.named_children if c.type != 'comment']
        if t.type == 'parenthesized_type' and len(children) == 1:
            return self.declared_keys(children[0], f, tv, depth + 1)
        if t.type in ('object_type', 'interface_body'):
            keys = []
            for member in children:
                if member.type != 'property_signature': return None
                name = member.child_by_field_name('name')
                if name is None or name.type not in ('property_identifier', 'identifier', 'string'): return None
                key = string_value(name, f.src) if name.type == 'string' else text(name, f.src)
                if key in keys: return None
                keys.append(key)
            return keys
        if t.type == 'type_identifier':
            name = text(t, f.src)
            if name in tv:
                bound = tv.sources.get(name) if isinstance(tv, TypeEnvironment) else None
                return self.declared_keys(bound[0], bound[1], bound[2], depth + 1) if bound else None
            found = self.find_type(f, t, name)
            if found is not None and found[0] != 'external':
                node, df = found
                return self.declared_keys(node, df, {}, depth + 1)
        if t.type == 'type_alias_declaration' and t.child_by_field_name('type_parameters') is None:
            return self.declared_keys(t.child_by_field_name('value'), f, tv, depth + 1)
        if t.type == 'interface_declaration' and t.child_by_field_name('type_parameters') is None:
            if self.interface_augmented(t, f): return None
            wrappers = ('export_statement', 'ambient_declaration')
            scope = t.parent
            while scope is not None and scope.type in wrappers: scope = scope.parent
            siblings = []
            for child in scope.named_children if scope is not None else []:
                while child.type in wrappers and child.named_children: child = child.named_children[-1]
                siblings.append(child)
            name = text(t.child_by_field_name('name'), f.src)
            if sum(c.type in ('interface_declaration', 'class_declaration') and
                   text(c.child_by_field_name('name'), f.src) == name for c in siblings) != 1:
                return None
            parts = [t.child_by_field_name('body')]
            for child in children:
                if child.type == 'extends_type_clause':
                    parts += [c for c in child.named_children if c.type != 'comment']
        elif t.type == 'intersection_type':
            parts = children
        else:
            return None
        keys = []
        for part in parts:
            selected = self.declared_keys(part, f, tv, depth + 1)
            if selected is None or any(key in keys for key in selected): return None
            keys += selected
        return keys

    def interface_augmented(self, node, f):
        if self.augmented_interfaces is None:
            self.augmented_interfaces = set()
            wrappers = ('export_statement', 'ambient_declaration')
            for source in self.ix.files.values():
                for declaration in source.root.named_children:
                    while declaration.type in wrappers and declaration.named_children:
                        declaration = declaration.named_children[-1]
                    if declaration.type != 'module': continue
                    spec = string_value(declaration.child_by_field_name('name'), source.src)
                    target = self.ix.resolve_module(source.rel, spec) if spec is not None else None
                    if target is None: continue
                    body = declaration.child_by_field_name('body')
                    for member in body.named_children if body is not None else []:
                        while member.type in wrappers and member.named_children: member = member.named_children[-1]
                        if member.type != 'interface_declaration': continue
                        name = text(member.child_by_field_name('name'), source.src)
                        found = self.export_decl(self.ix.files[target], name, set())
                        if found is not None and found[0] != 'external':
                            self.augmented_interfaces.add((found[1].rel, found[0].start_byte))
        return (f.rel, node.start_byte) in self.augmented_interfaces

    def flatten(self, t, kind):
        out = []
        for c in t.named_children:
            if c.type == kind: out += self.flatten(c, kind)
            else: out.append(c)
        return out

    def union(self, members, f, tv, depth):
        schemas, is_null, enums = [], False, []
        for c in members:
            s = self.ts(c, f, tv, depth + 1)
            if s.get('x-sade-void'): continue
            if s.get('type') == 'null': is_null = True; continue
            if 'enum' in s and len(s) == 2 and s.get('type') in ('string', 'number', 'integer', 'boolean'):
                enums.append(s); continue
            schemas.append(s)
        if enums:
            types = {e['type'] for e in enums}
            values = [v for e in enums for v in e['enum']]
            e = {'type': types.pop() if len(types) == 1 else sorted(types), 'enum': list(dict.fromkeys(values))}
            # `string | 'a'` collapses to string
            if not any(s.get('type') == e['type'] and 'enum' not in s for s in schemas): schemas.append(e)
        uniq = []
        for s in schemas:
            if s not in uniq: uniq.append(s)
        if not uniq: out = {'type': 'null'} if is_null else {}
        elif len(uniq) == 1: out = uniq[0]
        else:
            simple = [s for s in uniq if set(s) == {'type'} and isinstance(s['type'], str)]
            out = {'type': [s['type'] for s in uniq]} if len(simple) == len(uniq) else {'anyOf': uniq}
        return nullable(out) if is_null and uniq else out

    def generic(self, name, args, f, at, tv, depth):
        last = name.rsplit('.', 1)[-1]
        a = lambda i: self.ts(args[i], f, tv, depth + 1) if i < len(args) else unknown('missing-type-argument')
        if last in ARRAYS:
            s = {'type': 'array', 'items': a(0)}
            if 'Set' in last: s['uniqueItems'] = True
            return s
        if last in ('Record', 'Map', 'ReadonlyMap', 'Dictionary'):
            key = self.ts(args[0], f, tv, depth + 1) if args else {}
            value = a(1) if len(args) > 1 else {}
            if key.get('enum') and last == 'Record':
                return {'type': 'object', 'properties': {str(k): copy.deepcopy(value) for k in key['enum']}, 'required': [str(k) for k in key['enum']]}
            return {'type': 'object', 'additionalProperties': value if value else True}
        if last in ('Partial', 'DeepPartial'):
            s = copy.deepcopy(self.deref(a(0)))
            s.pop('required', None)
            return s
        if last == 'Required':
            s = copy.deepcopy(self.deref(a(0)))
            if s.get('properties'): s['required'] = list(s['properties'])
            return s
        if last in ('Pick', 'Omit') and len(args) == 2:
            s = copy.deepcopy(self.deref(a(0)))
            keys = self.ts(args[1], f, tv, depth + 1)
            names = [str(k) for k in keys.get('enum') or []]
            props = s.get('properties') or {}
            keep = [k for k in props if (k in names) == (last == 'Pick')]
            out = {'type': 'object', 'properties': {k: props[k] for k in keep}}
            req = [r for r in s.get('required') or [] if r in keep]
            if req: out['required'] = req
            return out
        if last in PASS_THROUGH:
            return a(0) if args else unknown('raw ' + last)
        if args and args[0].type == 'type_query':
            qualifier, _, member = name.partition('.')
            binding = self.ix.lookup(f, at, qualifier)
            utilities = ('input', 'output', 'infer')
            if binding is not None and binding.kind == 'import' and binding.spec == 'zod':
                utility = member if binding.imported in ('z', '*', 'default') else binding.imported if not member else None
                if utility in utilities:
                    target = next(iter(args[0].named_children), None)
                    value = self.ev.ev(target, Ctx(f, {}))
                    if isinstance(value, CallV):
                        schema = self.zod_value_schema(value, 'input' if utility == 'input' else 'output', depth + 1)
                        if schema is not None: return schema
                    return unknown('zod-type-operand')
                if last in utilities: return unknown('zod-type-utility')
        if last in ('infer', 'input', 'output', 'InferType', 'TypeOf', 'Infer', 'InferAttributes', 'InferCreationAttributes', 'Static'):
            return a(0) if args else unknown(last)
        if last in ('Types.ObjectId', 'ObjectId'): return dict(OBJECT_ID)
        return self.named(name, f, at, args, tv, depth)

    def named(self, name, f, at, args, tv, depth):
        last = name.rsplit('.', 1)[-1]
        found = self.find_type(f, at, name.split('.')[0]) if '.' not in name else None
        if found is None and '.' in name:
            return self.ts_nested(name, f, at, tv, depth)
        if found is not None and found[0] == 'external' and 'prisma' in str(found[1]) and '.' not in name:
            # the generated Prisma client is not in source: its enums and models are the schema.prisma ones
            if found[2] in self.prisma_enums: return {'type': 'string', 'enum': list(self.prisma_enums[found[2]])}
            if found[2] in self.prisma_models: return self.prisma_model(found[2])
        if found is None or found[0] == 'external':
            if last in WELL_KNOWN: return dict(WELL_KNOWN[last])
            where = (' (' + found[1] + ')') if found else ''
            return {'type': 'object', 'x-sade-unknown': 'external-type ' + name + where,
                    'description': 'Type ' + name + ' is declared outside the scanned source.'}
        node, df = found
        return self.decl_schema(node, df, args, tv, depth + 1, last, f)

    def ts_nested(self, name, f, at, tv, depth):
        last = name.rsplit('.', 1)[-1]
        if last in WELL_KNOWN: return dict(WELL_KNOWN[last])
        return {'type': 'object', 'x-sade-unknown': 'external-type ' + name, 'description': 'Type ' + name + ' is declared outside the scanned source.'}

    def decl_schema(self, node, df, args, tv, depth, name='', use_file=None):
        t = node.type
        argschemas = [self.ts(x, use_file or df, tv, depth + 1) for x in args] if args else []
        params = self.type_params(node, df)
        env = TypeEnvironment({p: unknown('unbound-type-parameter ' + p) for p in params}, {})
        tp = node.child_by_field_name('type_parameters')
        parameters = [c for c in tp.named_children if c.type == 'type_parameter'] if tp is not None else []
        for i, (p, parameter) in enumerate(zip(params, parameters)):
            if i < len(args):
                env[p] = argschemas[i]
                env.sources[p] = (args[i], use_file or df, tv)
                continue
            default = parameter.child_by_field_name('value')
            if default is not None and default.named_children:
                value = default.named_children[-1]
                # Defaults see earlier bindings only; later assignments must not alter their source scope.
                prior = TypeEnvironment(dict(env), dict(env.sources))
                env[p] = self.ts(value, df, prior, depth + 1)
                env.sources[p] = (value, df, prior)
        if t == 'enum_declaration':
            return self.enum_schema(node, df)
        if t == 'interface_declaration':
            if env.sources:
                return self.interface_inline(node, df, env, depth)
            return self.component_for(node, df, lambda: self.interface_inline(node, df, env, depth))
        if t == 'type_alias_declaration':
            value = node.child_by_field_name('value')
            if value is not None and value.type in ('object_type', 'intersection_type') and not env.sources:
                return self.component_for(node, df, lambda: self.ts(value, df, env, depth + 1))
            return self.ts(value, df, env, depth + 1)
        if t in CLASS_TYPES:
            if env.sources:
                return self.class_inline(node, df, env, depth)
            if params:
                return self.component_for(node, df, lambda: self.class_inline(node, df, env, depth))
            return self.class_ref(node, df)
        if t == 'variable_declarator':
            # `export const UserSchema = z.object(...)` used as a type via z.infer, or a const object enum
            val = self.ev.declarator_value(node, Ctx(df, {}))
            return self.value_schema(val, depth + 1)
        return unknown('declaration ' + t)

    def type_params(self, node, f):
        tp = node.child_by_field_name('type_parameters')
        if tp is None: return []
        return [text(c.child_by_field_name('name') or c, f.src) for c in tp.named_children if c.type == 'type_parameter']

    def component_for(self, node, f, build):
        nm = node.child_by_field_name('name')
        name = text(nm, f.src) if nm is not None else 'Anonymous'
        key = (f.rel, node.id)
        cname = self.component_name(name, key)
        if cname in self.components or key in self.building:
            return self.ref(cname)
        self.building.add(key)
        self.components[cname] = {'type': 'object'}
        try:
            schema = build()
        finally:
            self.building.discard(key)
        if not isinstance(schema, dict): schema = {}
        if set(schema) == {'$ref'} and schema['$ref'] != self.ref(cname)['$ref']:
            del self.components[cname]          # alias of another named type: no component of its own
            self.names.pop(key, None)
            return dict(schema)
        schema = dict(schema)
        schema.setdefault('x-sade-evidence', [f.evidence(node, 'ts-type-declaration')])
        doc, origin = self.ix.doc_comment(f, node)
        if doc and 'description' not in schema:
            schema['description'] = re.split(r'\n\s*@', doc)[0].strip() or doc
            schema['x-sade-description-origin'] = origin if origin == 'jsdoc' else 'comment'
        self.components[cname] = schema
        return self.ref(cname)

    def enum_schema(self, node, f):
        body = node.child_by_field_name('body')
        values, i = [], 0
        for c in (body.named_children if body is not None else []):
            if c.type == 'enum_assignment':
                val = c.child_by_field_name('value')
                sv = string_value(val, f.src)
                if sv is not None: values.append(sv)
                elif val is not None and val.type == 'number':
                    try: i = int(text(val, f.src)); values.append(i); i += 1
                    except ValueError: pass
            elif c.type in ('property_identifier', 'string'):
                values.append(i); i += 1
        types = sorted({'string' if isinstance(v, str) else 'integer' for v in values})
        nm = node.child_by_field_name('name')
        out = {'type': types[0] if len(types) == 1 else types, 'enum': values} if values else {'type': 'string'}
        out['x-sade-ts-enum'] = text(nm, f.src) if nm is not None else ''
        return out

    def members_schema(self, body, f, tv, depth):
        props, required = {}, []
        extra = None
        for m in body.named_children:
            if m.type == 'property_signature':
                n = m.child_by_field_name('name')
                if n is None: continue
                name = string_value(n, f.src) if n.type == 'string' else text(n, f.src)
                opt = any(c.type == '?' for c in m.children)
                s = self.ts(m.child_by_field_name('type'), f, tv, depth + 1)
                if s.get('x-sade-void'): continue
                s = self.with_doc(dict(s), f, m)
                s.setdefault('x-sade-evidence', [f.evidence(m, 'ts-property-signature')]) if '$ref' not in s else None
                props[name] = s
                if not opt: required.append(name)
            elif m.type == 'index_signature':
                t = m.child_by_field_name('type')
                extra = self.ts(t, f, tv, depth + 1) if t is not None else True
        out = {'type': 'object', 'properties': props}
        if required: out['required'] = required
        if extra is not None: out['additionalProperties'] = extra or True
        return out

    def with_doc(self, s, f, node):
        doc, origin = self.ix.doc_comment(f, node)
        if doc:
            body = re.split(r'\n\s*@', doc)[0].strip()
            if body:
                if '$ref' in s: s = {'allOf': [s]}
                s['description'] = body
                s['x-sade-description-origin'] = 'jsdoc' if origin == 'jsdoc' else 'comment'
        return s

    def interface_inline(self, node, f, tv, depth):
        body = node.child_by_field_name('body')
        parts = []
        for c in node.named_children:
            if c.type == 'extends_type_clause':
                for x in c.named_children:
                    parts.append(self.deref(self.ts(x, f, tv, depth + 1)))
        own = self.members_schema(body, f, tv, depth) if body is not None else {'type': 'object', 'properties': {}}
        if parts:
            return merge_object([p for p in parts if isinstance(p, dict)] + [own])
        return own

    # ---------- classes ----------
    def class_ref(self, node, f):
        return self.component_for(node, f, lambda: self.class_inline(node, f, {}, 0))

    def class_inline(self, node, f, tv, depth):
        src = f.src
        parts = []
        heritage = next((c for c in node.children if c.type == 'class_heritage'), None)
        for x in (heritage.named_children if heritage is not None else []):
            if x.type == 'implements_clause': continue
            val = x.child_by_field_name('value') or (x.named_children[0] if x.named_children else None) if x.type == 'extends_clause' else x
            if val is None: continue
            parts.append(self.heritage_schema(val, f, tv, depth))
        unknown_base = any(p is None for p in parts)     # code-worker: a base whose members are not read
        vparts = [self.validated_of(p) for p in parts]
        validated = None if any(v is None for v in vparts) else {}
        for v in vparts if validated is not None else []:
            for k, ns in v.items(): validated[k] = validated.get(k, frozenset()) | ns
        decs = [decorator_parts(d, src) for d in decorators_of(node)]
        timestamps = any(n == 'Schema' and a and re.search(r'timestamps\s*:\s*true', text(a[0], src)) for n, a in decs) or \
            any(n == 'Table' and a and re.search(r'timestamps\s*:\s*true', text(a[0], src)) for n, a in decs)
        props, required, order = {}, [], []
        body = node.child_by_field_name('body')
        members = body.named_children if body is not None else []
        for m in members:
            if m.type in ('public_field_definition', 'field_definition'):
                if any(c.type == 'static' for c in m.children): continue
                n = m.child_by_field_name('name') or m.child_by_field_name('property')
                if n is None or n.type == 'private_property_identifier': continue
                if any(c.type == 'accessibility_modifier' and text(c, src) in ('private', 'protected') for c in m.children): continue
                name = string_value(n, src) if n.type == 'string' else text(n, src)
                optional = any(c.type == '?' for c in m.children)
                tnode = m.child_by_field_name('type')
                value = m.child_by_field_name('value')
                if tnode is not None:
                    s = self.ts(tnode, f, tv, depth + 1)
                elif value is not None:
                    s = self.literal_schema(value, f)
                else:
                    s = unknown('untyped-class-field', 'Class field `' + name + '` has no type annotation.')
                if value is not None and value.type in ('arrow_function', 'function_expression'): continue
                s = dict(s)
                pdecs = [decorator_parts(d, src) for d in decorators_of(m)]
                name, s, req = self.apply_property_decorators(name, s, not optional, pdecs, f, tv, depth)
                if name is None: continue
                vnames = self.validator_decorators(m, f)
                if vnames and validated is not None: validated[name] = validated.get(name, frozenset()) | vnames
                if value is not None and 'default' not in s:
                    lit = self.const_of(value, f)
                    if lit is not None and not isinstance(lit, (dict, list)): s['default'] = lit
                s = self.with_doc(s, f, m)
                if '$ref' not in s: s.setdefault('x-sade-evidence', [f.evidence(m, 'ts-class-property')])
                if name not in props: order.append(name)
                props[name] = s
                if req and name not in required: required.append(name)
                if not req and name in required: required.remove(name)
            elif m.type == 'method_definition' and text(m.child_by_field_name('name'), src) == 'constructor':
                for i, pattern, t2, default, pdecs in param_patterns(m):
                    p = pattern.parent if pattern is not None else None
                    if p is None or not any(c.type in ('accessibility_modifier', 'readonly') for c in p.children): continue
                    if any(c.type == 'accessibility_modifier' and text(c, src) in ('private', 'protected') for c in p.children): continue
                    name = text(pattern, src)
                    s = self.ts(t2, f, tv, depth + 1) if t2 is not None else unknown('untyped-constructor-property')
                    props[name] = s; order.append(name)
                    if p.type == 'required_parameter': required.append(name)
        if any(n == 'Schema' for n, a in decs) and '_id' not in props and not any(n in ('Entity', 'Table') for n, a in decs):
            props = {'_id': {'type': 'string', 'pattern': '^[0-9a-fA-F]{24}$', 'readOnly': True, 'x-sade-origin': 'mongoose default _id'}, **props}
        if timestamps:
            for k in ('createdAt', 'updatedAt'):
                if k not in props:
                    props[k] = {'type': 'string', 'format': 'date-time', 'readOnly': True, 'x-sade-origin': 'orm-timestamps option'}
        self.validated[(f.rel, node.id)] = validated
        own = {'type': 'object', 'properties': props}
        if required: own['required'] = required
        if unknown_base:
            own['additionalProperties'] = unknown('base-class', 'Members inherited from a base class that is not read from source.')
        parts = [p for p in parts if isinstance(p, dict) and p]
        if parts:
            return merge_object([self.deref(p) for p in parts] + [own])
        return own

    def heritage_schema(self, val, f, tv, depth):
        src = f.src
        if val.type == 'call_expression':
            fnode = val.child_by_field_name('function')
            fn = text(fnode, src).rsplit('.', 1)[-1]
            if fnode is not None and fnode.type == 'identifier':
                # `import { PartialType as MPartial } from '@nestjs/mapped-types'`: the helper is known by its imported name
                b = self.ix.lookup(f, fnode, fn)
                if b is not None and b.kind == 'import' and b.imported not in ('default', '*', 'cjs', '') and \
                        b.imported in ('PartialType', 'PickType', 'OmitType', 'IntersectionType'):
                    fn = b.imported
            args = [c for c in val.child_by_field_name('arguments').named_children if c.type != 'comment']
            if fn in ('PartialType', 'PickType', 'OmitType', 'IntersectionType') and args:
                # @nestjs/mapped-types copies class-validator metadata (inheritValidationMetadata): Partial/Intersection all of
                # it, Pick/Omit that of the kept keys; kept here under x-sade-validated, which merge_object drops
                if fn == 'IntersectionType':
                    hs = [self.heritage_schema(a, f, tv, depth) for a in args]
                    out = merge_object([copy.deepcopy(self.deref(h)) for h in hs])
                    vs = [self.validated_of(h) for h in hs]
                    out['x-sade-validated'] = None if any(v is None for v in vs) else {k: n for v in vs for k, n in v.items()}
                    return out
                h = self.heritage_schema(args[0], f, tv, depth)
                base = copy.deepcopy(self.deref(h))
                base['x-sade-validated'] = self.validated_of(h)
                if fn == 'PartialType':
                    base.pop('required', None)
                    return base
                keys = []
                if len(args) > 1:
                    v = self.ev.ev(args[1], Ctx(f, {}))
                    keys = [x.value for x in (v.items if isinstance(v, ArrV) else []) if isinstance(x, Const)]
                props = base.get('properties') or {}
                keep = [k for k in props if (k in keys or (props[k] or {}).get('x-sade-property-name') in keys) == (fn == 'PickType')]
                out = {'type': 'object', 'properties': {k: props[k] for k in keep}, 'x-sade-validated': base['x-sade-validated']}
                req = [r for r in base.get('required') or [] if r in keep]
                if req: out['required'] = req
                return out
            if fn in ('Document', 'Model', 'BaseEntity', 'AggregateRoot', 'mixin'):
                return {}
            if fn == 'createZodDto' and args:      # nestjs-zod style: the DTO is the zod schema (or shape) given
                found = self._zod_arg(args[0], Ctx(f, {}), depth + 1)
                return found if isinstance(found, dict) and 'x-sade-unknown' not in found else None
            return None                     # createZodDto(schema), a mixin of a package ...: members not known
        if val.type in ('identifier', 'member_expression', 'nested_identifier'):
            name = text(val, src)
            found = self.find_type(f, val, name.split('.')[0]) if '.' not in name else None
            if found is None or found[0] == 'external':
                return {} if name.rsplit('.', 1)[-1] in FIELDLESS_BASES else None
            node, df = found
            if node.type in CLASS_TYPES: return self.class_ref(node, df)
            return {}
        if val.type == 'generic_type' or val.type == 'type_identifier':
            return self.ts(val, f, tv, depth + 1)
        return {}

    def validated_of(self, schema):
        """class-validator-decorated properties of a class schema (a component $ref or a mapped-type part); None: not known."""
        if not isinstance(schema, dict): return None
        if '$ref' in schema:
            cname = schema['$ref'].rsplit('/', 1)[-1]
            return self.validated.get(next((k for k, v in self.names.items() if v == cname), None))
        return schema.get('x-sade-validated', None if schema.get('properties') else {})

    def validator_decorators(self, member, f):
        """Names of the member's decorators that may register class-validator metadata (any decorator not from a known
        non-validating package: class-validator's own, a custom registerDecorator one, a local applyDecorators one)."""
        out = set()
        for d in decorators_of(member):
            inner = d.named_children[0] if d.named_children else None
            fn = inner.child_by_field_name('function') if inner is not None and inner.type == 'call_expression' else inner
            root = fn
            while root is not None and root.type == 'member_expression': root = root.child_by_field_name('object')
            if root is None or root.type != 'identifier': continue
            b = self.ix.lookup(f, root, text(root, f.src))
            if b is not None and b.kind == 'import' and b.spec in NON_VALIDATOR_MODULES: continue
            out.add(text(fn, f.src).rsplit('.', 1)[-1])
        return frozenset(out)

    def whitelisted(self, schema, depth=0):
        """Request-side view of a class DTO under ValidationPipe({ whitelist: true }): properties without class-validator
        metadata are removed (and in @ValidateNested classes). Returns a $ref to a separate component so the class's own
        component, which responses may share, is unchanged. Anything not known keeps every property."""
        if depth > 8 or not isinstance(schema, dict): return schema
        if schema.get('type') == 'array' and isinstance(schema.get('items'), dict):
            items = self.whitelisted(schema['items'], depth + 1)
            return schema if items is schema['items'] else {**schema, 'items': items}
        if '$ref' not in schema: return schema
        validated = self.validated_of(schema)
        if not validated: return schema         # not a read class, or no metadata at all (that case is not settled here)
        cname = schema['$ref'].rsplit('/', 1)[-1]
        comp = self.deref(schema)
        props = comp.get('properties') or {}
        kept = {k: (self.whitelisted(v, depth + 1) if 'ValidateNested' in validated[k] else v) for k, v in props.items() if k in validated}
        if kept == props: return schema
        rname = self.component_name(cname + '.Whitelisted', ('whitelist', cname))
        if rname not in self.components:
            out = {**comp, 'properties': kept}
            req = [r for r in comp.get('required') or [] if r in kept]
            if req: out['required'] = req
            else: out.pop('required', None)
            self.components[rname] = out
        return self.ref(rname)

    def literal_schema(self, value, f):
        t = value.type
        if t in ('string', 'template_string'): return {'type': 'string'}
        if t == 'number': return {'type': 'integer' if re.fullmatch(r'-?\d+', text(value, f.src)) else 'number'}
        if t in ('true', 'false'): return {'type': 'boolean'}
        if t == 'array': return {'type': 'array'}
        if t == 'object': return {'type': 'object'}
        if t == 'new_expression' and text(value.child_by_field_name('constructor'), f.src) == 'Date':
            return {'type': 'string', 'format': 'date-time'}
        return unknown('untyped-initializer', 'Field type follows its initializer, which is not a literal.')

    def const_of(self, node, f):
        v = self.ev.ev(node, Ctx(f, {}))
        return self.py(v)

    def py(self, v, depth=0):
        if depth > 6: return None
        v = self.ev.deref(v) if isinstance(v, ModuleV) else v
        if isinstance(v, Const): return v.value
        if isinstance(v, ArrV): return [self.py(x, depth + 1) for x in v.items]
        if isinstance(v, ObjV):
            out = {}
            for k in v.props:
                out[k] = self.py(self.ev.obj_get(v, k), depth + 1)
            return out
        return None

    def enum_values(self, v):
        """@IsEnum(X) / enum: X argument -> list of values (TS enum, const object, array)."""
        if isinstance(v, ObjV):
            vals = [self.py(self.ev.obj_get(v, k)) for k in v.props]
            if getattr(v, 'enum', False):
                # numeric TS enums have reverse mappings at runtime; only values are accepted
                pass
            return [x for x in vals if isinstance(x, (str, int, float))]
        if isinstance(v, ArrV):
            return [x for x in (self.py(i) for i in v.items) if isinstance(x, (str, int, float))]
        return None

    def class_target(self, node, f):
        """`() => Dto`, `Dto`, `[Dto]` -> (ClassV|None, is_array)."""
        if node is None: return None, False
        if node.type == 'arrow_function':
            body = node.child_by_field_name('body')
            return self.class_target(body, f)
        if node.type == 'array' and node.named_children:
            c, _ = self.class_target(node.named_children[0], f)
            return c, True
        v = self.ev.ev(node, Ctx(f, {}))
        v = self.ev.deref(v)
        if isinstance(v, ClassV): return v, False
        if isinstance(v, ExtV) and v.path and v.path[-1] in ('String', 'Number', 'Boolean', 'Date'): return v, False
        if isinstance(v, ExtV) and v.module == 'global' and v.path[-1] in ('String', 'Number', 'Boolean', 'Date', 'Object'): return v, False
        return None, False

    def class_schema_of(self, v):
        if isinstance(v, ClassV): return self.class_ref(v.node, v.file)
        if isinstance(v, ExtV) and v.path:
            return dict(WELL_KNOWN.get(v.path[-1], {'type': 'object'}))
        return unknown('class-reference')

    def apply_property_decorators(self, name, s, required, decs, f, tv, depth):
        src = f.src
        is_array = s.get('type') == 'array'
        def target():
            return s['items'] if is_array and isinstance(s.get('items'), dict) else s
        notes = []
        for dname, args in decs:
            opts = None
            if dname in ('Exclude', 'ApiHideProperty'):
                return None, s, False
            if dname == 'Expose' and args:
                o = self.py(self.ev.ev(args[0], Ctx(f, {})))
                if isinstance(o, dict) and isinstance(o.get('name'), str):
                    s['x-sade-name-origin'] = 'class-transformer @Expose'; s['x-sade-property-name'] = name; name = o['name']
                continue
            first = lambda: self.py(self.ev.ev(args[0], Ctx(f, {}))) if args else None
            each = any(re.search(r'each\s*:\s*true', text(a, src)) for a in args)
            tgt = s['items'] if each and isinstance(s.get('items'), dict) else s
            simple = {'IsString': {'type': 'string'}, 'IsInt': {'type': 'integer'}, 'IsNumber': {'type': 'number'}, 'IsBoolean': {'type': 'boolean'},
                      'IsEmail': {'type': 'string', 'format': 'email'}, 'IsUUID': {'type': 'string', 'format': 'uuid'},
                      'IsUrl': {'type': 'string', 'format': 'uri'}, 'IsURL': {'type': 'string', 'format': 'uri'},
                      'IsDateString': {'type': 'string', 'format': 'date-time'}, 'IsISO8601': {'type': 'string', 'format': 'date-time'},
                      'IsDate': {'type': 'string', 'format': 'date-time'}, 'IsMongoId': {'type': 'string', 'pattern': '^[0-9a-fA-F]{24}$'},
                      'IsNumberString': {'type': 'string', 'pattern': '^-?\\d+(\\.\\d+)?$'}, 'IsPhoneNumber': {'type': 'string'},
                      'IsMobilePhone': {'type': 'string'}, 'IsAlphanumeric': {'type': 'string', 'pattern': '^[A-Za-z0-9]*$'},
                      'IsAlpha': {'type': 'string', 'pattern': '^[A-Za-z]*$'}, 'IsJWT': {'type': 'string'}, 'IsHexColor': {'type': 'string'},
                      'IsLatitude': {'type': 'number', 'minimum': -90, 'maximum': 90}, 'IsLongitude': {'type': 'number', 'minimum': -180, 'maximum': 180},
                      'IsStrongPassword': {'type': 'string'}, 'IsBooleanString': {'type': 'string', 'enum': ['true', 'false', '1', '0']},
                      'IsObject': {'type': 'object'}, 'IsIP': {'type': 'string'}, 'IsPostalCode': {'type': 'string'},
                      'IsCreditCard': {'type': 'string'}, 'IsCurrency': {'type': 'string'}, 'IsJSON': {'type': 'string'},
                      'IsMilitaryTime': {'type': 'string', 'format': 'time'}, 'IsTimeZone': {'type': 'string'}, 'IsLocale': {'type': 'string'}}
            if dname in simple:
                for k, v in simple[dname].items():
                    if k == 'type' and '$ref' in tgt: continue
                    if k == 'type' and isinstance(tgt.get('type'), list) and 'null' in tgt['type']:
                        tgt['type'] = [v, 'null']          # `bio?: string | null` / nullable: true stays nullable
                        continue
                    tgt[k] = v
                tgt.pop('x-sade-unknown', None)
                if tgt.get('description', '').startswith('Not determinable') or tgt.get('description', '').startswith('Declared as') or \
                        tgt.get('description', '').startswith('Class field'):
                    tgt.pop('description', None)
                notes.append('@' + dname)
            elif dname in ('IsOptional', 'ApiPropertyOptional'):
                required = False
            elif dname in ('IsNotEmpty', 'IsDefined', 'ArrayNotEmpty'):
                required = True
                if dname == 'IsNotEmpty' and tgt.get('type') == 'string': tgt.setdefault('minLength', 1)
                if dname == 'ArrayNotEmpty': s.setdefault('minItems', 1)
            elif dname == 'Length' and args:
                vals = [self.py(self.ev.ev(a, Ctx(f, {}))) for a in args[:2]]
                if isinstance(vals[0], int): tgt['minLength'] = vals[0]
                if len(vals) > 1 and isinstance(vals[1], int): tgt['maxLength'] = vals[1]
            elif dname in ('MinLength', 'MaxLength', 'Min', 'Max', 'ArrayMinSize', 'ArrayMaxSize') and args:
                v = first()
                key = {'MinLength': 'minLength', 'MaxLength': 'maxLength', 'Min': 'minimum', 'Max': 'maximum',
                       'ArrayMinSize': 'minItems', 'ArrayMaxSize': 'maxItems'}[dname]
                if isinstance(v, (int, float)) and not isinstance(v, bool): (s if dname.startswith('Array') else tgt)[key] = v
            elif dname == 'IsPositive':
                tgt['exclusiveMinimum'] = 0
            elif dname == 'IsNegative':
                tgt['exclusiveMaximum'] = 0
            elif dname == 'Matches' and args:
                if args[0].type == 'regex':
                    pat = args[0].child_by_field_name('pattern')
                    tgt['pattern'] = text(pat, src)
                else:
                    v = first()
                    if isinstance(v, str): tgt['pattern'] = v
            elif dname in ('IsEnum', 'IsIn') and args:
                vals = self.enum_values(self.ev.deref(self.ev.ev(args[0], Ctx(f, {}))))
                if vals:
                    types = sorted({'string' if isinstance(x, str) else 'number' if isinstance(x, float) else 'integer' for x in vals})
                    tgt.pop('$ref', None); tgt.pop('x-sade-unknown', None)
                    tgt['type'] = types[0] if len(types) == 1 else types
                    tgt['enum'] = vals
            elif dname == 'IsArray':
                if s.get('type') != 'array':
                    items = {k: v for k, v in s.items() if k not in ('x-sade-evidence',)} if s and not s.get('x-sade-unknown') else {}
                    s.clear(); s.update({'type': 'array', 'items': items})
                    is_array = True
            elif dname in ('Type', 'ValidateNested') and args:
                cls, arr = self.class_target(args[0], f)
                if cls is not None:
                    inner = self.class_schema_of(cls)
                    if s.get('type') == 'array' or arr:
                        s.clear(); s.update({'type': 'array', 'items': inner})
                    else:
                        s.clear(); s.update(inner)
            elif dname in ('ApiProperty', 'ApiPropertyOptional', 'ApiResponseProperty', 'Field') and args:
                o = self.ev.deref(self.ev.ev(args[0], Ctx(f, {})))
                if isinstance(o, ObjV):
                    s, required = self.swagger_property(o, s, required, f)
            elif dname in ('Column', 'PrimaryColumn', 'PrimaryGeneratedColumn', 'CreateDateColumn', 'UpdateDateColumn',
                           'DeleteDateColumn', 'VersionColumn', 'ObjectIdColumn', 'Prop'):
                s, required = self.orm_column(dname, args, s, required, f)
            elif dname in ('OneToMany', 'ManyToMany', 'ManyToOne', 'OneToOne', 'HasMany', 'BelongsTo', 'HasOne', 'BelongsToMany'):
                s['x-sade-relation'] = dname
                required = False
            elif dname == 'AllowNull' and args and text(args[0], src) == 'false':
                required = True
            elif dname == 'AllowNull':
                required = False
            elif dname == 'Default':
                v = first()
                if v is not None and not isinstance(v, (dict, list)): s['default'] = v
        if notes and '$ref' not in s:
            s.setdefault('x-sade-validation', notes) if False else None
        return name, s, required

    def swagger_property(self, o, s, required, f):
        get = lambda k: self.ev.obj_get(o, k) if k in o.props else None
        d = self.py(get('description')) if 'description' in o.props else None
        if isinstance(d, str) and d:
            if '$ref' in s: s = {'allOf': [s]}
            s['description'] = d; s['x-sade-description-origin'] = 'openapi-annotation'
        if 'example' in o.props:
            ex = self.py(get('example'))
            if ex is not None: s['example'] = ex; s['x-sade-example-origin'] = 'openapi-annotation'
        if 'required' in o.props:
            r = self.py(get('required'))
            if isinstance(r, bool): required = r
        if 'enum' in o.props:
            vals = self.enum_values(self.ev.deref(get('enum')))
            if vals:
                tgt = s['items'] if s.get('type') == 'array' and isinstance(s.get('items'), dict) else s
                tgt.pop('$ref', None); tgt.pop('x-sade-unknown', None)
                types = sorted({'string' if isinstance(x, str) else 'integer' if isinstance(x, int) else 'number' for x in vals})
                tgt['type'] = types[0] if len(types) == 1 else types
                tgt['enum'] = vals
        for k in ('minimum', 'maximum', 'minLength', 'maxLength', 'format', 'pattern', 'default', 'minItems', 'maxItems', 'readOnly', 'writeOnly', 'deprecated'):
            if k in o.props:
                v = self.py(get(k))
                if v is not None and not isinstance(v, (dict, list)) and '$ref' not in s: s[k] = v
        if s.get('x-sade-unknown') and 'type' in o.props:
            tv = self.ev.deref(get('type'))
            if isinstance(tv, ClassV): s = self.class_ref(tv.node, tv.file)
            elif isinstance(tv, ArrV) and tv.items and isinstance(tv.items[0], ClassV):
                s = {'type': 'array', 'items': self.class_ref(tv.items[0].node, tv.items[0].file)}
        if 'nullable' in o.props and self.py(get('nullable')) is True: s = nullable(s)
        return s, required

    def orm_column(self, dname, args, s, required, f):
        src = f.src
        opts = None
        for a in args:
            v = self.ev.deref(self.ev.ev(a, Ctx(f, {})))
            if isinstance(v, ObjV): opts = v
            elif isinstance(v, Const) and isinstance(v.value, str) and dname in ('PrimaryGeneratedColumn',) and v.value == 'uuid':
                s.clear(); s.update({'type': 'string', 'format': 'uuid'})
            elif isinstance(v, (ExtV, MemberV)) and dname == 'Column':
                dt = text(a, src).rsplit('.', 1)[-1]
                m = re.match(r'([A-Z]+)', dt)
                if m and m.group(1) in DATA_TYPES and (s.get('x-sade-unknown') or not s.get('type')):
                    s.clear(); s.update(DATA_TYPES[m.group(1)])
        if dname in ('PrimaryGeneratedColumn', 'CreateDateColumn', 'UpdateDateColumn', 'DeleteDateColumn', 'VersionColumn', 'ObjectIdColumn'):
            s['readOnly'] = True
        if dname == 'DeleteDateColumn': required = False
        if dname == 'Prop' and opts is None:
            required = False
            for a in args:
                if a.type == 'array' and a.named_children:
                    t = self.mongoose_type(self.ev.ev(a.named_children[0], Ctx(f, {})), None, None)
                    if t is not None: s.clear(); s.update({'type': 'array', 'items': t})
        if opts is not None:
            get = lambda k: self.ev.obj_get(opts, k)
            if 'nullable' in opts.props and self.py(get('nullable')) is True:
                required = False
                s.update(nullable({k: v for k, v in s.items()})) if '$ref' not in s else None
            if 'required' in opts.props and isinstance(self.py(get('required')), bool):
                required = self.py(get('required'))
            elif dname == 'Prop':
                required = False
            if 'length' in opts.props and isinstance(self.py(get('length')), int) and s.get('type') in ('string', ['string', 'null']):
                s['maxLength'] = self.py(get('length'))
            if 'enum' in opts.props:
                vals = self.enum_values(self.ev.deref(get('enum')))
                if vals: s.pop('$ref', None); s['enum'] = vals; s.setdefault('type', 'string' if isinstance(vals[0], str) else 'integer')
            if 'select' in opts.props and self.py(get('select')) is False:
                s['writeOnly'] = True
            if 'default' in opts.props:
                dv = self.py(get('default'))
                if dv is not None and not isinstance(dv, (dict, list)): s['default'] = dv
            if 'type' in opts.props and s.get('x-sade-unknown'):
                tv = self.ev.deref(get('type'))
                if isinstance(tv, ClassV): s.clear(); s.update(self.class_ref(tv.node, tv.file))
        return s, required

    # ---------- evaluated values (validation libraries, ORM schemas, classes) ----------
    def value_schema(self, v, depth=0, direction=None):
        if depth > 10: return unknown('schema-depth-limit')
        v = self.ev.deref(v) if isinstance(v, ModuleV) else v
        if isinstance(v, ClassV): return self.class_ref(v.node, v.file)
        if isinstance(v, CallV):
            lib = self.library_of(v)
            if lib in ('joi', 'zod', 'yup'):
                return self.chain_schema(v.node, v.ctx, depth, direction)
            if lib == 'mongoose-schema':
                return self.mongoose_schema(v, depth)
            if lib == 'mongoose-model':
                return self.mongoose_model_ref(v)
        if isinstance(v, ObjV) and getattr(v, 'enum', False):
            vals = self.enum_values(v)
            if vals: return {'type': 'string' if all(isinstance(x, str) for x in vals) else 'integer', 'enum': vals}
        if isinstance(v, ObjV):
            vals = self.py(v)
            if isinstance(vals, dict) and vals and all(isinstance(x, str) for x in vals.values()):
                return {'type': 'string', 'enum': list(vals.values()), 'x-sade-origin': 'const object values'}
        return unknown('value-not-a-schema', 'The referenced value is not a recognised schema definition.')

    def root_ext(self, node, ctx):
        """Innermost callee of a call/member chain -> evaluated value (ExtV for library roots)."""
        cur = node
        while cur is not None:
            if cur.type == 'call_expression': cur = cur.child_by_field_name('function')
            elif cur.type == 'member_expression': cur = cur.child_by_field_name('object')
            elif cur.type in ('parenthesized_expression', 'await_expression', 'non_null_expression'): cur = cur.named_children[0]
            elif cur.type == 'new_expression': cur = cur.child_by_field_name('constructor')
            else: break
        if cur is None: return None, None
        return cur, self.ev.ev(cur, ctx)

    def library_of(self, v):
        if not isinstance(v, CallV): return None
        callee = self.ev.deref(v.callee)
        if isinstance(callee, ExtV) and callee.module == 'mongoose':
            if callee.path in (('Schema',), ('default', 'Schema')): return 'mongoose-schema'
            if not v.new and callee.path in (('model',), ('default', 'model')): return 'mongoose-model'
        root_node, root = self.root_ext(v.node, v.ctx)
        if isinstance(root, ExtV):
            mod = root.module
            if mod in VALIDATOR_LIBS: return VALIDATOR_LIBS[mod]
            if mod == 'global' and root.path and root.path[0] in ('z', 'Joi', 'yup'):
                return {'z': 'zod', 'Joi': 'joi', 'yup': 'yup'}[root.path[0]]
        if isinstance(root, CallV) and root is not v:
            library = self.library_of(root)
            if library not in ('mongoose-model', 'mongoose-schema'): return library
        # code-worker: a namespace import member (import * as auth … auth.RequestCodeBody.pick({…}))
        if isinstance(root, ModuleV) and root_node is not None and root_node.parent is not None \
                and root_node.parent.type == 'member_expression':
            member = self.ev.ev(root_node.parent, v.ctx)
            if isinstance(member, CallV) and member is not v:
                return self.library_of(member)
        # code-worker: a project helper that returns a schema (pageOf(item) => z.object({...}))
        if isinstance(self.ev.deref(root), FuncV) and root_node is not None and root_node.parent is not None \
                and root_node.parent.type == 'call_expression':
            produced = self.ev.ev(root_node.parent, v.ctx)
            if isinstance(produced, CallV) and produced.node is not root_node.parent:
                return self.library_of(produced)
        return None

    def chain(self, node, ctx, depth=0):
        """Decompose a builder chain into (root value, [(method, arg nodes)], ctx); follows identifiers holding chains."""
        calls = []
        cur = node
        while True:
            if cur.type in ('parenthesized_expression', 'await_expression', 'non_null_expression', 'as_expression', 'satisfies_expression'):
                cur = cur.named_children[0]; continue
            if cur.type == 'call_expression':
                fn = cur.child_by_field_name('function')
                args = self.ev.args_of(cur)
                if fn.type == 'member_expression':
                    calls.insert(0, (text(fn.child_by_field_name('property'), ctx.file.src), args))
                    cur = fn.child_by_field_name('object')
                    continue
                root = self.ev.ev(fn, ctx)
                if isinstance(self.ev.deref(root), FuncV) and depth < 6:
                    produced = self.ev.ev(cur, ctx)
                    if isinstance(produced, CallV) and produced.node is not cur:
                        r, inner, ictx, _ = self.chain(produced.node, produced.ctx, depth + 1)
                        return r, inner + [('__ctx__', ctx)] + calls, ictx, True
                calls.insert(0, (text(fn, ctx.file.src).rsplit('.', 1)[-1], args))
                return root, calls, ctx, True
            if cur.type == 'member_expression':
                prop = text(cur.child_by_field_name('property'), ctx.file.src)
                base = self.ev.ev(cur.child_by_field_name('object'), ctx)
                if isinstance(base, ExtV):
                    return ExtV(base.module, base.path + (prop,)), calls, ctx, False
                v = self.ev.member(base, prop)
                if isinstance(v, CallV) and depth < 6:
                    r, inner, ictx, _ = self.chain(v.node, v.ctx, depth + 1)
                    return r, inner + [('__ctx__', ctx)] + calls, ictx, True
                return v, calls, ctx, False
            if cur.type == 'identifier':
                v = self.ev.ev(cur, ctx)
                if isinstance(v, CallV) and depth < 6:
                    r, inner, ictx, _ = self.chain(v.node, v.ctx, depth + 1)
                    return r, inner + [('__ctx__', ctx)] + calls, ictx, True
                return v, calls, ctx, False
            return self.ev.ev(cur, ctx), calls, ctx, False

    def chain_schema(self, node, ctx, depth=0, direction=None):
        root, calls, ctx0, _ = self.chain(node, ctx)
        lib = None
        if isinstance(root, ExtV):
            lib = VALIDATOR_LIBS.get(root.module) or ({'z': 'zod', 'Joi': 'joi', 'yup': 'yup'}.get(root.path[0]) if root.module == 'global' and root.path else None)
        if lib == 'zod': return self.zod(_zod_calls(root, calls), ctx0, depth, direction)
        if lib == 'yup': return self.yup(calls, ctx0, depth)
        return self.joi(calls, ctx0, depth)

    def _arg_schema(self, node, ctx, depth):
        """Nested schema argument (Joi.array().items(X), z.array(X), object field values)."""
        v = self.ev.ev(node, ctx)
        if isinstance(v, CallV) and self.library_of(v) in ('joi', 'zod', 'yup'):
            return self.chain_schema(v.node, v.ctx, depth + 1)
        if node.type in ('call_expression', 'member_expression'):
            return self.chain_schema(node, ctx, depth + 1)
        if isinstance(v, ObjV):
            return self.object_fields(v, depth + 1, self._arg_schema)
        return unknown('schema-reference', 'Nested schema `' + text(node, ctx.file.src)[:60] + '` not resolved.')

    def object_fields(self, obj, depth, convert):
        props, required = {}, []
        for k, n in obj.props.items():
            if isinstance(n, Val):
                continue
            s = convert(n, obj.ctx, depth)
            req = s.pop('x-required', False)
            s.setdefault('x-sade-evidence', [obj.file.evidence(n, 'validation-schema-field')]) if '$ref' not in s else None
            props[k] = s
            if req: required.append(k)
        out = {'type': 'object', 'properties': props}
        if required: out['required'] = required
        return out

    def _obj_arg(self, node, ctx):
        v = self.ev.deref(self.ev.ev(node, ctx))
        return v if isinstance(v, ObjV) else None

    def _num(self, args, ctx, i=0):
        if len(args) <= i: return None
        v = self.ev.ev(args[i], ctx)
        return v.value if isinstance(v, Const) and isinstance(v.value, (int, float)) and not isinstance(v.value, bool) else None

    def _vals(self, args, ctx):
        out = []
        for a in args:
            v = self.ev.deref(self.ev.ev(a, ctx))
            if isinstance(v, ArrV): out += [x.value for x in v.items if isinstance(x, Const)]
            elif isinstance(v, Const): out.append(v.value)
            elif isinstance(v, ObjV): out += self.enum_values(v) or []
        return out

    def joi(self, calls, ctx, depth):
        s, required = {}, False
        for name, args in calls:
            if name == '__ctx__': ctx = args; continue
            if name in ('string',): s.update({'type': 'string'})
            elif name == 'number': s.update({'type': 'number'})
            elif name == 'boolean' or name == 'bool': s.update({'type': 'boolean'})
            elif name == 'date': s.update({'type': 'string', 'format': 'date-time'})
            elif name == 'binary': s.update({'type': 'string', 'format': 'binary'})
            elif name in ('any', 'alternatives'): pass
            elif name == 'array':
                s.update({'type': 'array'})
                s.setdefault('items', {})
            elif name in ('object',):
                s.update({'type': 'object'})
                if args:
                    o = self._obj_arg(args[0], ctx)
                    if o is not None: s.update(self.object_fields(o, depth, self.joi_field))
            elif name in ('keys', 'append') and args:
                o = self._obj_arg(args[0], ctx)
                if o is not None:
                    more = self.object_fields(o, depth, self.joi_field)
                    s.setdefault('properties', {}).update(more['properties'])
                    if more.get('required'): s['required'] = list(dict.fromkeys((s.get('required') or []) + more['required']))
                    s['type'] = 'object'
            elif name == 'items' and args:
                s['items'] = self._arg_schema(args[0], ctx, depth)
            elif name == 'integer': s['type'] = 'integer'
            elif name == 'email': s['format'] = 'email'
            elif name in ('uri',): s['format'] = 'uri'
            elif name in ('uuid', 'guid'): s['format'] = 'uuid'
            elif name == 'isoDate': s.update({'type': 'string', 'format': 'date-time'})
            elif name == 'hex': s['pattern'] = '^[0-9a-fA-F]*$'
            elif name in ('alphanum',): s['pattern'] = '^[A-Za-z0-9]*$'
            elif name in ('pattern', 'regex') and args:
                if args[0].type == 'regex': s['pattern'] = text(args[0].child_by_field_name('pattern'), ctx.file.src)
            elif name in ('min', 'max', 'length'):
                n = self._num(args, ctx)
                if n is None:
                    continue
                t = s.get('type')
                if t == 'string': key = {'min': 'minLength', 'max': 'maxLength', 'length': 'minLength'}[name]
                elif t == 'array': key = {'min': 'minItems', 'max': 'maxItems', 'length': 'minItems'}[name]
                elif t == 'object': key = {'min': 'minProperties', 'max': 'maxProperties', 'length': 'minProperties'}[name]
                else: key = {'min': 'minimum', 'max': 'maximum', 'length': None}[name]
                if key: s[key] = n
                if name == 'length' and key: s[key.replace('min', 'max')] = n
            elif name == 'greater': s['exclusiveMinimum'] = self._num(args, ctx)
            elif name == 'less': s['exclusiveMaximum'] = self._num(args, ctx)
            elif name == 'positive': s['exclusiveMinimum'] = 0
            elif name in ('valid', 'only', 'equal'):
                vals = self._vals(args, ctx)
                if vals and all(not isinstance(x, (dict, list)) for x in vals):
                    vals = [x for x in vals if x is not None]
                    s['enum'] = vals
                    if 'type' not in s and vals: s['type'] = 'string' if isinstance(vals[0], str) else 'number'
            elif name == 'required' or name == 'exist': required = True
            elif name in ('optional', 'allow') and name == 'optional': required = False
            elif name == 'allow':
                if any(text(a, ctx.file.src) == 'null' for a in args): s = nullable(s)
            elif name == 'default':
                v = self._vals(args[:1], ctx)
                if v and not isinstance(v[0], (dict, list)) and v[0] is not None: s['default'] = v[0]
            elif name in ('description', 'label') and args:
                v = self.ev.ev(args[0], ctx)
                if isinstance(v, Const) and isinstance(v.value, str) and name == 'description':
                    s['description'] = v.value; s['x-sade-description-origin'] = 'decorator-argument'
            elif name == 'example' and args:
                v = self._vals(args[:1], ctx)
                if v: s['example'] = v[0]; s['x-sade-example-origin'] = 'decorator-argument'
        if required: s['x-required'] = True
        return s

    def joi_field(self, node, ctx, depth):
        if node.type in ('call_expression',):
            _, calls, start, _ = self.chain(node, ctx)
            return self.joi(calls, start, depth + 1)
        v = self.ev.ev(node, ctx)
        if isinstance(v, CallV):
            _, calls, start, _ = self.chain(v.node, v.ctx)
            return self.joi(calls, start, depth + 1)
        if isinstance(v, ObjV):
            return self.object_fields(v, depth + 1, self.joi_field)
        return unknown('schema-reference', 'Field schema `' + text(node, ctx.file.src)[:60] + '` not resolved.')

    def zod(self, calls, ctx, depth, direction=None):
        if direction and (not calls or calls[0][0] not in ZOD_CONSTRUCTORS):
            return unknown('zod-schema-constructor')
        s, optional = {}, False
        for name, args in calls:
            if name == '__ctx__': ctx = args; continue
            if name.startswith('coerce.'):
                if direction == 'input':
                    s = unknown('zod-coercion-input')
                    continue
                name = name[7:]
            if s.get('x-sade-unknown') == 'zod-coercion-input' and name not in (
                    'array', 'nullable', 'nullish', 'optional', 'default', 'describe'):
                continue
            if name == 'string': s.update({'type': 'string'})
            elif name == 'number': s.update({'type': 'number'})
            elif name == 'bigint': s.update({'type': 'integer', 'format': 'int64'})
            elif name == 'boolean': s.update({'type': 'boolean'})
            elif name == 'date': s.update({'type': 'string', 'format': 'date-time'})
            elif name in ('any', 'unknown'): s['x-sade-open'] = True
            elif name == 'null': s.update({'type': 'null'})
            elif name in ('object', 'strictObject', 'looseObject'):
                s.update({'type': 'object'})
                if args:
                    o = self._obj_arg(args[0], ctx)
                    if o is not None:
                        s.update(self.zod_object(o, depth, direction))
            elif name in ('extend', 'merge', 'augment') and args:
                more = self._zod_extension(args[0], ctx, depth, direction)
                s.setdefault('properties', {}).update(more.get('properties') or {})
                if 'properties' not in more or 'additionalProperties' in more:
                    s['additionalProperties'] = more.get('additionalProperties', unknown('schema-extension'))
                # Extension fields override the base field, including its optionality.
                required = [key for key in s.get('required', []) if key not in (more.get('properties') or {})]
                required.extend(more.get('required') or [])
                if required: s['required'] = required
                else: s.pop('required', None)
            elif name in ('pick', 'omit') and args:
                o = self._obj_arg(args[0], ctx)
                keys = list(o.props) if o is not None else []
                props = s.get('properties') or {}
                keep = [k for k in props if (k in keys) == (name == 'pick')]
                s['properties'] = {k: props[k] for k in keep}
                if s.get('required'): s['required'] = [r for r in s['required'] if r in keep]
            elif name in ('partial', 'required'):
                props = s.get('properties') or {}
                selected = set(props)
                if args:
                    mask = self._obj_arg(args[0], ctx)
                    if mask is None or not mask.complete or mask.spreads or any(k not in props for k in mask.props):
                        s = unknown('validation-mask-unresolved'); continue
                    selected = set()
                    for key in mask.props:
                        value = self.ev.deref(self.ev.obj_get(mask, key))
                        if not isinstance(value, Const) or type(value.value) is not bool:
                            s = unknown('validation-mask-unresolved'); break
                        if value.value: selected.add(key)
                    if s.get('x-sade-unknown') == 'validation-mask-unresolved': continue
                required = set(s.get('required') or [])
                required = required - selected if name == 'partial' else required | selected
                s['required'] = [k for k in props if k in required]
            elif name == 'array':
                if s and not args:
                    s = {'type': 'array', 'items': s}
                else:
                    s = {'type': 'array', 'items': self._zod_arg(args[0], ctx, depth, direction) if args else {}}
            elif name in ('enum', 'nativeEnum', 'literal'):
                vals = self._vals(args, ctx)
                if not vals and args:
                    v = self.ev.deref(self.ev.ev(args[0], ctx))
                    vals = self.enum_values(v) or []
                if vals:
                    kind = 'string' if all(isinstance(x, str) for x in vals) else 'boolean' if all(isinstance(x, bool) for x in vals) \
                        else 'integer' if all(isinstance(x, int) and not isinstance(x, bool) for x in vals) else 'number'
                    s.update({'type': kind, 'enum': vals})
            elif name in ('union', 'discriminatedUnion') and args:
                arr = self.ev.ev(args[-1], ctx)
                items = arr.items if isinstance(arr, ArrV) else []
                s['anyOf'] = [self.value_schema(i, depth + 1, direction) for i in items]
            elif name == 'record':
                s.update({'type': 'object', 'additionalProperties': self._zod_arg(args[-1], ctx, depth, direction) if args else True})
            elif name == 'int': s['type'] = 'integer'
            elif name == 'email': s['format'] = 'email'; s.setdefault('type', 'string')      # z.email() in zod 4
            elif name == 'url': s['format'] = 'uri'; s.setdefault('type', 'string')
            elif name in ('uuid', 'uuidv4', 'uuidv6', 'uuidv7', 'guid', 'cuid', 'cuid2', 'ulid', 'nanoid'):
                s['format'] = 'uuid' if name.startswith(('uuid', 'guid')) else name
                s.setdefault('type', 'string')
            elif name in ('datetime',): s['format'] = 'date-time'; s.setdefault('type', 'string')
            elif name in ('iso.datetime', 'iso.date', 'iso.time', 'iso.duration'):
                s.update({'type': 'string', 'format': {'iso.datetime': 'date-time'}.get(name, name[4:])})
            elif name in ('min', 'max', 'length', 'gte', 'lte', 'gt', 'lt', 'nonempty'):
                n = self._num(args, ctx) if name != 'nonempty' else 1
                if n is None: continue
                t = s.get('type')
                base = {'min': 'min', 'gte': 'min', 'max': 'max', 'lte': 'max', 'length': 'len', 'nonempty': 'min', 'gt': 'xmin', 'lt': 'xmax'}[name]
                if t == 'string': keys = {'min': ['minLength'], 'max': ['maxLength'], 'len': ['minLength', 'maxLength']}.get(base, [])
                elif t == 'array': keys = {'min': ['minItems'], 'max': ['maxItems'], 'len': ['minItems', 'maxItems']}.get(base, [])
                else: keys = {'min': ['minimum'], 'max': ['maximum'], 'xmin': ['exclusiveMinimum'], 'xmax': ['exclusiveMaximum']}.get(base, [])
                for k in keys: s[k] = n
            elif name == 'positive': s['exclusiveMinimum'] = 0
            elif name == 'nonnegative': s['minimum'] = 0
            elif name == 'regex' and args and args[0].type == 'regex':
                s['pattern'] = text(args[0].child_by_field_name('pattern'), ctx.file.src)
            elif name in ('optional', 'nullish'):
                optional = True
                if name == 'nullish': s = nullable(s)
            elif name == 'nullable': s = nullable(s)
            elif name == 'default':
                optional = direction != 'output'
                v = self._vals(args[:1], ctx)
                if v and not isinstance(v[0], (dict, list)) and v[0] is not None: s['default'] = v[0]
            elif name == 'describe' and args:
                v = self.ev.ev(args[0], ctx)
                if isinstance(v, Const) and isinstance(v.value, str): s['description'] = v.value; s['x-sade-description-origin'] = 'decorator-argument'
            elif name == 'transform' and direction == 'output':
                s = self.zod_transform(args[0], ctx, s) if args else unknown('zod-transform-output')
            elif name in ('lazy', 'preprocess', 'pipe') and args:
                if name == 'preprocess' and direction == 'input':
                    s = unknown('zod-preprocess-input')
                    continue
                if name == 'pipe' and s and direction != 'output': continue
                target = args[-1] if name == 'preprocess' or (name == 'pipe' and direction == 'output') else args[0]
                if name == 'lazy': target = _returned(target)
                if target is None or depth > 12:
                    s = unknown('schema-reference', 'z.' + name + '(…) could not be followed.')
                    continue
                s = dict(self.deref(self._zod_arg(target, ctx, depth, direction)))
                required = s.pop('x-required', False)
                if direction: optional = not required
            elif direction == 'output' and name not in ('brand', 'readonly', 'strict', 'strip'):
                return unknown('zod-method-output')
        if not optional: s['x-required'] = True
        return s

    def zod_transform(self, callback, ctx, schema):
        """Infer only inline synchronous callbacks with one side-effect-free return expression."""
        unresolved = unknown('zod-transform-output')
        if callback.type not in ('arrow_function', 'function_expression') or any(c.type == 'async' for c in callback.children):
            return unresolved
        params = param_patterns(callback)
        if any(pattern is None or pattern.type != 'identifier' or default is not None or decorators
               for _, pattern, _, default, decorators in params):
            return unresolved
        body = callback.child_by_field_name('body')
        if body is not None and body.type == 'statement_block':
            statements = [s for s in body.named_children if s.type != 'comment']
            if len(statements) != 1 or statements[0].type != 'return_statement': return unresolved
            body = next((c for c in statements[0].named_children if c.type != 'comment'), None)
        while body is not None and body.type == 'parenthesized_expression':
            body = next((c for c in body.named_children if c.type != 'comment'), None)
        if body is None: return unresolved
        src = ctx.file.src
        if body.type == 'number':
            if text(body, src).endswith('n'): return unresolved
            return {'type': 'integer' if re.fullmatch(r'\d+', text(body, src)) else 'number'}
        literals = {'string': 'string', 'true': 'boolean', 'false': 'boolean', 'null': 'null'}
        if body.type in literals: return {'type': literals[body.type]}
        if not params: return unresolved
        param = text(params[0][1], src)
        if body.type == 'identifier' and text(body, src) == param: return schema
        if body.type == 'member_expression' and schema.get('type') in ('string', 'array') and schema.get('format') != 'date-time' and (
                text(body.child_by_field_name('object'), src) == param and text(body.child_by_field_name('property'), src) == 'length'):
            return {'type': 'integer'}
        if body.type == 'call_expression':
            fn = body.child_by_field_name('function')
            args = self.ev.args_of(body)
            if (fn.type == 'identifier' and text(fn, src) == 'Number' and len(args) == 1 and
                    text(args[0], src) == param and self.ix.lookup(ctx.file, fn, 'Number') is None and
                    schema.get('type') in ('string', 'number', 'integer', 'boolean', 'null')):
                return {'type': 'number'}
        return unresolved

    def zod_value_schema(self, value, direction, depth=0):
        root, calls, start, direct = self.chain(value.node, value.ctx)
        if not isinstance(root, ExtV) or root.module != 'zod' or not calls: return None
        path = root.path
        if path[:1] in (('z',), ('default',)): path = path[1:]
        if path not in ((), ('iso',), ('coerce',)):
            # A directly imported constructor can have a local alias.
            if not direct or len(path) != 1 or path[0] not in ZOD_CONSTRUCTORS: return None
            calls = [(path[0], calls[0][1]), *calls[1:]]
        return self.zod(_zod_calls(root, calls), start, depth, direction)

    def _zod_extension(self, node, ctx, depth, direction=None):
        value = self.ev.deref(self.ev.ev(node, ctx))
        if isinstance(value, ObjV):
            return self.zod_object(value, depth, direction)
        if isinstance(value, MemberV) and value.prop == 'shape':
            schema = value.base
            if depth < 24 and isinstance(schema, CallV) and self.library_of(schema) == 'zod':
                return self.chain_schema(schema.node, schema.ctx, depth + 1, direction)
            return unknown('schema-extension')
        return self.deref(self._zod_arg(node, ctx, depth, direction))

    def _zod_arg(self, node, ctx, depth, direction=None):
        if depth > 14: return unknown('schema-depth-limit')
        v = self.ev.ev(node, ctx)
        if isinstance(v, CallV) or node.type == 'call_expression':
            if not isinstance(v, CallV): v = CallV(node, ctx.file, ctx, None)
            if direction:
                schema = self.zod_value_schema(v, direction, depth + 1)
                return schema if schema is not None else unknown('schema-reference')
            root, calls, start, _ = self.chain(v.node, v.ctx)
            return self.zod(_zod_calls(root, calls), start, depth + 1)
        if isinstance(v, ObjV) and not direction: return self.zod_object(v, depth + 1)
        return unknown('schema-reference')

    def zod_object(self, o, depth, direction=None):
        props, required = {}, []
        for k, n in o.props.items():
            if not hasattr(n, 'type'): continue
            s = self._zod_arg(n, o.ctx, depth, direction)
            s = dict(s)
            if s.pop('x-required', False): required.append(k)
            if '$ref' not in s: s.setdefault('x-sade-evidence', [o.file.evidence(n, 'validation-schema-field')])
            props[k] = s
        out = {'type': 'object', 'properties': props}
        if required: out['required'] = required
        return out

    def yup(self, calls, ctx, depth):
        s, required = {}, False
        for name, args in calls:
            if name == '__ctx__': ctx = args; continue
            if name in ('string',): s['type'] = 'string'
            elif name == 'number': s['type'] = 'number'
            elif name in ('boolean', 'bool'): s['type'] = 'boolean'
            elif name == 'date': s.update({'type': 'string', 'format': 'date-time'})
            elif name in ('object',) or name == 'shape':
                s['type'] = 'object'
                if args:
                    o = self._obj_arg(args[0], ctx)
                    if o is not None:
                        more = self.object_fields(o, depth, lambda n, c, d: self.yup(*self.chain(n, c)[1:3], d + 1) if n.type == 'call_expression' else self._yup_ref(n, c, d))
                        s.setdefault('properties', {}).update(more['properties'])
                        if more.get('required'): s['required'] = more['required']
            elif name == 'array':
                s = {'type': 'array', 'items': self._yup_ref(args[0], ctx, depth) if args else {}}
            elif name == 'of' and args:
                s['items'] = self._yup_ref(args[0], ctx, depth)
            elif name == 'integer': s['type'] = 'integer'
            elif name == 'email': s['format'] = 'email'
            elif name == 'url': s['format'] = 'uri'
            elif name == 'uuid': s['format'] = 'uuid'
            elif name in ('min', 'max', 'length'):
                n = self._num(args, ctx)
                if n is None: continue
                t = s.get('type')
                key = ({'min': 'minLength', 'max': 'maxLength', 'length': 'minLength'} if t == 'string' else
                       {'min': 'minItems', 'max': 'maxItems', 'length': 'minItems'} if t == 'array' else
                       {'min': 'minimum', 'max': 'maximum', 'length': None})[name]
                if key: s[key] = n
            elif name in ('oneOf',) and args:
                vals = self._vals(args[:1], ctx)
                if vals: s['enum'] = [v for v in vals if v is not None]
            elif name == 'required' or name == 'defined': required = True
            elif name in ('optional', 'notRequired'): required = False
            elif name == 'nullable': s = nullable(s)
            elif name == 'matches' and args and args[0].type == 'regex':
                s['pattern'] = text(args[0].child_by_field_name('pattern'), ctx.file.src)
        if required: s['x-required'] = True
        return s

    def _yup_ref(self, node, ctx, depth):
        v = self.ev.ev(node, ctx)
        if isinstance(v, CallV): return self.yup(*self.chain(v.node, v.ctx)[1:3], depth + 1)
        return unknown('schema-reference')

    def strip_required_markers(self, s):
        if isinstance(s, dict):
            s.pop('x-required', None)
            for v in s.values(): self.strip_required_markers(v)
        elif isinstance(s, list):
            for v in s: self.strip_required_markers(v)
        return s

    # ---------- mongoose ----------
    def mongoose_schema(self, v, depth=0):
        args = v.args
        if not args: return {'type': 'object'}
        obj = self.ev.deref(self.ev.ev(args[0], v.ctx))
        if not isinstance(obj, ObjV): return unknown('mongoose-schema-definition')
        out = self.mongoose_fields(obj, depth)
        opts = self.ev.deref(self.ev.ev(args[1], v.ctx)) if len(args) > 1 else None
        props = out['properties']
        props.setdefault('_id', {**OBJECT_ID, 'readOnly': True, 'x-sade-origin': 'mongoose default _id'})
        if isinstance(opts, ObjV) and 'timestamps' in opts.props:
            ts = self.ev.obj_get(opts, 'timestamps')
            if isinstance(ts, Const) and ts.value is True or isinstance(ts, ObjV):
                for k in ('createdAt', 'updatedAt'):
                    props.setdefault(k, {'type': 'string', 'format': 'date-time', 'readOnly': True, 'x-sade-origin': 'mongoose timestamps option'})
        return out

    def mongoose_fields(self, obj, depth):
        props, required = {}, []
        for k in obj.props:
            n = obj.props[k]
            val = self.ev.obj_get(obj, k)
            s, req = self.mongoose_field(val, n, obj, depth + 1)
            if s is None: continue
            if hasattr(n, 'type') and '$ref' not in s: s.setdefault('x-sade-evidence', [obj.file.evidence(n, 'mongoose-schema-path')])
            props[k] = s
            if req: required.append(k)
        out = {'type': 'object', 'properties': props}
        if required: out['required'] = required
        return out

    def mongoose_type(self, val, node, obj):
        if isinstance(val, ExtV):
            last = val.path[-1] if val.path else val.module
            if last in MONGOOSE_TYPES: return dict(MONGOOSE_TYPES[last])
            if val.module == 'global' and last in ('String', 'Number', 'Boolean', 'Date', 'Buffer', 'Object', 'Array', 'Map'):
                return dict(MONGOOSE_TYPES[last])
        if isinstance(val, MemberV) and val.prop in MONGOOSE_TYPES: return dict(MONGOOSE_TYPES[val.prop])
        if isinstance(val, Const) and isinstance(val.value, str) and val.value.capitalize() in MONGOOSE_TYPES:
            return dict(MONGOOSE_TYPES[val.value.capitalize()])
        return None

    def mongoose_field(self, val, node, obj, depth):
        if depth > 8: return {}, False
        t = self.mongoose_type(val, node, obj)
        if t is not None: return t, False
        if isinstance(val, ArrV):
            if not val.items: return {'type': 'array', 'items': {}}, False
            inner, _ = self.mongoose_field(val.items[0], None, obj, depth + 1)
            return {'type': 'array', 'items': inner or {}}, False
        if isinstance(val, CallV) and self.library_of(val) == 'mongoose-schema':
            return self.mongoose_schema(val, depth + 1), False
        if isinstance(val, ObjV):
            if 'type' in val.props:
                tv = self.ev.obj_get(val, 'type')
                s, _ = self.mongoose_field(tv, None, val, depth + 1)
                s = dict(s or {})
                get = lambda k: self.py(self.ev.obj_get(val, k)) if k in val.props else None
                req = get('required')
                required = req is True or (isinstance(req, list) and bool(req and req[0] is True))
                if isinstance(self.ev.obj_get(val, 'required'), (FuncV,)) if 'required' in val.props else False:
                    required = False
                enum = self.ev.deref(self.ev.obj_get(val, 'enum')) if 'enum' in val.props else None
                vals = self.enum_values(enum) if enum is not None else None
                if isinstance(enum, ObjV) and 'values' in enum.props:
                    vals = self.enum_values(self.ev.deref(self.ev.obj_get(enum, 'values')))
                tgt = s['items'] if s.get('type') == 'array' and isinstance(s.get('items'), dict) else s
                if vals: tgt['enum'] = vals
                for src_key, key in (('minlength', 'minLength'), ('maxlength', 'maxLength'), ('min', 'minimum'), ('max', 'maximum'),
                                     ('minLength', 'minLength'), ('maxLength', 'maxLength')):
                    v = get(src_key)
                    if isinstance(v, list) and v: v = v[0]
                    if isinstance(v, (int, float)) and not isinstance(v, bool): tgt[key] = v
                d = get('default')
                if d is not None and not isinstance(d, (dict, list)): s['default'] = d
                if get('select') is False: s['writeOnly'] = True
                ref = get('ref')
                if isinstance(ref, str) and 'refPath' not in val.props: s['x-sade-ref-model'] = ref
                m = get('match')
                if 'match' in val.props:
                    mn = val.props['match']
                    if hasattr(mn, 'type') and mn.type == 'regex': tgt['pattern'] = text(mn.child_by_field_name('pattern'), val.file.src)
                if get('lowercase') or get('trim'): pass
                return s, required
            nested = self.mongoose_fields(val, depth + 1)
            return nested, False
        if isinstance(val, Const) and val.value is None:
            return {}, False
        return unknown('mongoose-path-type', 'Mongoose path type not resolved from source.'), False

    def mongoose_model_ref(self, v):
        """mongoose.model('Name', schema) -> component."""
        args = v.args
        name = self.ev.ev(args[0], v.ctx) if args else None
        if not isinstance(name, Const) or not isinstance(name.value, str): return unknown('mongoose-model-name')
        cname = name.value
        key = ('mongoose', v.file.rel, v.node.id)
        comp = self.component_name(cname, key)
        self.mongoose_models[comp] = v
        if comp in self.components: return self.ref(comp)
        if len(args) > 1:
            self.components[comp] = {'type': 'object'}
            sv = self.ev.deref(self.ev.ev(args[1], v.ctx))
            if isinstance(sv, CallV) and self.library_of(sv) == 'mongoose-schema':
                schema = self.mongoose_schema(sv)
            elif isinstance(sv, ClassV):
                schema = self.deref(self.class_ref(sv.node, sv.file))
            else:
                schema = unknown('mongoose-schema-not-resolved', 'Schema passed to mongoose.model is not resolvable from source.')
            schema = dict(schema)
            schema.setdefault('title', cname)
            schema['x-sade-evidence'] = [v.file.evidence(v.node, 'mongoose-model')]
            schema['x-sade-model'] = 'mongoose ' + cname
            self.components[comp] = schema
            return self.ref(comp)
        reg = self.models().get(cname)
        if reg: return reg()
        return unknown('mongoose-model ' + cname)

    def mongoose_ref_model(self, name, owner):
        """Resolve populate refs only to a unique, actual Mongoose model declaration."""
        if owner not in self.ix.files: return unknown('mongoose-populate-model-scope')
        if self.mongoose_registry is None:
            reg = {}
            for f in self.ix.files.values():
                stack = [f.root]
                while stack:
                    n = stack.pop()
                    stack.extend(n.named_children)
                    if n.type != 'call_expression': continue
                    ctx = Ctx(f, {})
                    callee = self.ev.deref(self.ev.ev(n.child_by_field_name('function'), ctx))
                    if not isinstance(callee, ExtV) or callee.module != 'mongoose' or \
                            callee.path not in (('model',), ('default', 'model')): continue
                    v = self.ev.ev(n, ctx)
                    if not isinstance(v, CallV) or len(v.args) < 2: continue
                    model_name = self.ev.ev(v.args[0], v.ctx)
                    if isinstance(model_name, Const) and isinstance(model_name.value, str):
                        scope = (self.ix.package_of(f.rel), f.service, model_name.value)
                        reg.setdefault(scope, []).append(v)
            self.mongoose_registry = reg
        scope = (self.ix.package_of(owner), self.ix.files[owner].service, name)
        models = self.mongoose_registry.get(scope, [])
        if len(models) != 1: return unknown('mongoose-populate-ref-model')
        schema = self.mongoose_model_ref(models[0])
        if self.deref(schema).get('type') != 'object': return unknown('mongoose-populate-ref-schema')
        return schema

    # ---------- sequelize ----------
    def sequelize_attributes(self, obj, ctx, model_name, opts=None, evidence=None):
        props, required = {}, []
        for k in obj.props:
            val = self.ev.obj_get(obj, k)
            n = obj.props[k]
            s, req = self.sequelize_attr(val, n, obj)
            if hasattr(n, 'type'): s.setdefault('x-sade-evidence', [obj.file.evidence(n, 'sequelize-attribute')])
            props[k] = s
            if req: required.append(k)
        if 'id' not in props:
            props = {'id': {'type': 'integer', 'readOnly': True, 'x-sade-origin': 'sequelize default primary key'}, **props}
        timestamps = True
        if isinstance(opts, ObjV) and 'timestamps' in opts.props:
            tv = self.ev.obj_get(opts, 'timestamps')
            timestamps = not (isinstance(tv, Const) and tv.value is False)
        if timestamps:
            for k in ('createdAt', 'updatedAt'):
                props.setdefault(k, {'type': 'string', 'format': 'date-time', 'readOnly': True, 'x-sade-origin': 'sequelize timestamps default'})
        out = {'type': 'object', 'properties': props}
        if required: out['required'] = required
        out['x-sade-model'] = 'sequelize ' + model_name
        if evidence: out['x-sade-evidence'] = [evidence]
        return out

    def sequelize_type(self, val, node, f):
        raw = text(node, f.src) if node is not None and hasattr(node, 'type') else ''
        m = re.search(r'(?:DataTypes?|Sequelize|DataType)\.([A-Z]+)', raw)
        if m and m.group(1) in DATA_TYPES:
            s = dict(DATA_TYPES[m.group(1)])
            if m.group(1) == 'ENUM':
                pass
            enum = re.search(r'\.ENUM\s*\(([^)]*)\)', raw)
            if enum:
                vals = re.findall(r'["\']([^"\']*)["\']', enum.group(1))
                s = {'type': 'string', 'enum': vals}
            arr = re.search(r'\.ARRAY\s*\(\s*(?:DataTypes?|Sequelize|DataType)\.([A-Z]+)', raw)
            if arr and arr.group(1) in DATA_TYPES: s = {'type': 'array', 'items': dict(DATA_TYPES[arr.group(1)])}
            sl = re.search(r'\.STRING\s*\(\s*(\d+)', raw)
            if sl: s['maxLength'] = int(sl.group(1))
            return s
        m = re.search(r'\.ENUM\s*\(([^)]*)\)', raw)
        if m:
            return {'type': 'string', 'enum': re.findall(r'["\']([^"\']*)["\']', m.group(1))}
        if isinstance(val, (MemberV, ExtV)):
            last = val.prop if isinstance(val, MemberV) else (val.path[-1] if val.path else '')
            if last in DATA_TYPES: return dict(DATA_TYPES[last])
        return None

    def sequelize_attr(self, val, node, obj):
        f = obj.file
        s = self.sequelize_type(val, node, f) if not isinstance(val, ObjV) else None
        if s is not None: return s, False
        if isinstance(val, ObjV) and 'type' in val.props:
            tnode = val.props['type']
            s = self.sequelize_type(self.ev.obj_get(val, 'type'), tnode, f) or unknown('sequelize-type')
            get = lambda k: self.py(self.ev.obj_get(val, k)) if k in val.props else None
            required = get('allowNull') is False
            if get('allowNull') is True: s = nullable(s)
            if get('primaryKey') is True:
                required = True
                if get('autoIncrement') is True: s['readOnly'] = True
            vals = get('values')
            if isinstance(vals, list) and vals: s['enum'] = vals
            d = get('defaultValue')
            if d is not None and not isinstance(d, (dict, list)): s['default'] = d
            if 'validate' in val.props:
                vv = self.ev.deref(self.ev.obj_get(val, 'validate'))
                if isinstance(vv, ObjV):
                    if 'isEmail' in vv.props: s['format'] = 'email'
                    if 'isUrl' in vv.props: s['format'] = 'uri'
                    if 'isUUID' in vv.props: s['format'] = 'uuid'
                    if 'notEmpty' in vv.props and s.get('type') == 'string': s['minLength'] = 1
                    ln = self.py(self.ev.obj_get(vv, 'len')) if 'len' in vv.props else None
                    if isinstance(ln, list) and len(ln) == 2 and all(isinstance(x, int) for x in ln):
                        s['minLength'], s['maxLength'] = ln
                    for key, out in (('min', 'minimum'), ('max', 'maximum')):
                        x = self.py(self.ev.obj_get(vv, key)) if key in vv.props else None
                        if isinstance(x, (int, float)) and not isinstance(x, bool): s[out] = x
                    isin = self.py(self.ev.obj_get(vv, 'isIn')) if 'isIn' in vv.props else None
                    if isinstance(isin, list) and isin and isinstance(isin[0], list): s['enum'] = isin[0]
            return s, required
        return unknown('sequelize-attribute', 'Attribute definition not resolved from source.'), False

    # ---------- prisma ----------
    def _parse_prisma(self):
        for rel, data in sorted(self.ix.other_files.items()):
            if not rel.endswith('.prisma'): continue
            src = data.decode('utf-8', 'replace')
            src_nc = re.sub(r'//[^\n]*', '', src)
            for m in re.finditer(r'^\s*(model|enum|type|view)\s+(\w+)\s*\{(.*?)^\s*\}', src_nc, re.S | re.M):
                kind, name, body = m.group(1), m.group(2), m.group(3)
                line = src_nc[:m.start(2)].count('\n') + 1
                if kind == 'enum':
                    vals = [x.split()[0] for x in body.splitlines() if x.strip() and not x.strip().startswith('@')]
                    self.prisma_enums[name] = vals
                else:
                    fields = []
                    for i, l in enumerate(body.splitlines()):
                        l = l.strip()
                        if not l or l.startswith('@@') or l.startswith('//'): continue
                        fm = re.match(r'(\w+)\s+(\w+)(\[\])?(\?)?(.*)$', l)
                        if fm: fields.append((fm.group(1), fm.group(2), bool(fm.group(3)), bool(fm.group(4)), fm.group(5), line + i))
                    self.prisma_models[name] = fields
                    self.prisma_files[name] = rel

    def prisma_model(self, name, include=None, select=None):
        if name not in self.prisma_models: return None
        if select is None and include is None:
            key = ('prisma', name)
            cname = self.component_name(name, key)
            if cname not in self.components:
                self.components[cname] = {'type': 'object'}
                self.components[cname] = self._prisma_schema(name, None, None)
            return self.ref(cname)
        return self._prisma_schema(name, include, select)

    def _prisma_schema(self, name, include, select):
        props, required = {}, []
        rel = self.prisma_files.get(name, '')
        for fname, ftype, is_list, optional, rest, line in self.prisma_models[name]:
            is_relation = ftype in self.prisma_models
            if select is not None and fname not in select: continue
            if is_relation and not ((include and fname in include) or (select and fname in select)): continue
            if ftype in PRISMA_TYPES: s = dict(PRISMA_TYPES[ftype])
            elif ftype in self.prisma_enums: s = {'type': 'string', 'enum': list(self.prisma_enums[ftype])}
            elif is_relation: s = self.prisma_model(ftype) or {}
            else: s = unknown('prisma-type ' + ftype)
            if '@db.Uuid' in rest or re.search(r'@default\(\s*uuid\(\)', rest): s['format'] = 'uuid'
            if is_list: s = {'type': 'array', 'items': s}
            if optional: s = nullable(s)
            if '$ref' not in s: s['x-sade-evidence'] = [{'file': rel, 'line': line, 'rule': 'prisma-model-field'}]
            props[fname] = s
            if not optional and not is_list or (is_list and not is_relation): required.append(fname)
        out = {'type': 'object', 'properties': props, 'x-sade-model': 'prisma ' + name}
        if required: out['required'] = required
        return out

    def prisma_name(self, accessor):
        """prisma.user -> 'User' (model names are matched case-insensitively on the first letter)."""
        for name in self.prisma_models:
            if name[:1].lower() + name[1:] == accessor or name == accessor: return name
        return None

    # ---------- model registry (name-based fallback) ----------
    def models(self):
        if self.model_registry is not None: return self.model_registry
        reg = {}
        pat = re.compile(rb'(mongoose\.model|\bmodel\s*(?:<[^>]*>)?\s*\(|\.define\s*\(|\.init\s*\(|@Entity|@Table|@Schema\s*\()')
        for rel in sorted(self.ix.files):
            f = self.ix.files[rel]
            if not pat.search(f.src): continue
            stack = [f.root]
            while stack:
                n = stack.pop()
                stack.extend(n.named_children)
                if n.type == 'call_expression':
                    fn = n.child_by_field_name('function')
                    ft = text(fn, f.src)
                    args = self.ev.args_of(n)
                    if not args: continue
                    name = string_value(args[0], f.src)
                    if re.search(r'(^|\.)model$', ft) and name and len(args) > 1:
                        reg.setdefault(name, self._lazy_call(f, n))
                    elif ft.endswith('.define') and name and len(args) > 1 and args[1].type in ('object', 'identifier'):
                        reg.setdefault(name, self._lazy_define(f, n))
                    elif ft.endswith('.init') and len(args) >= 1 and args[0].type == 'object' and fn.type == 'member_expression':
                        cname = text(fn.child_by_field_name('object'), f.src)
                        if re.fullmatch(r'[A-Z]\w*', cname):
                            reg.setdefault(cname, self._lazy_init(f, n, cname))
                elif n.type in CLASS_TYPES:
                    decs = [decorator_parts(d, f.src)[0] for d in decorators_of(n)]
                    nm = n.child_by_field_name('name')
                    if nm is not None and any(d in ('Entity', 'Table', 'Schema', 'ObjectType') for d in decs):
                        reg.setdefault(text(nm, f.src), (lambda node=n, file=f: self.class_ref(node, file)))
        for name in self.prisma_models:
            reg.setdefault(name, (lambda n=name: self.prisma_model(n)))
        self.model_registry = reg
        return reg

    def _lazy_call(self, f, n):
        def build():
            v = self.ev.ev(n, Ctx(f, {}))
            if isinstance(v, CallV): return self.mongoose_model_ref(v)
            return unknown('model')
        return build

    def _lazy_define(self, f, n):
        def build():
            args = self.ev.args_of(n)
            name = string_value(args[0], f.src)
            key = ('sequelize', f.rel, n.id)
            cname = self.component_name(name, key)
            if cname in self.components: return self.ref(cname)
            self.components[cname] = {'type': 'object'}
            ctx = Ctx(f, {})
            obj = self.ev.deref(self.ev.ev(args[1], ctx))
            opts = self.ev.deref(self.ev.ev(args[2], ctx)) if len(args) > 2 else None
            if isinstance(obj, ObjV):
                self.components[cname] = self.sequelize_attributes(obj, ctx, name, opts, f.evidence(n, 'sequelize-define'))
            else:
                self.components[cname] = unknown('sequelize-attributes')
            return self.ref(cname)
        return build

    def _lazy_init(self, f, n, cname_src):
        def build():
            args = self.ev.args_of(n)
            key = ('sequelize-init', f.rel, n.id)
            cname = self.component_name(cname_src, key)
            if cname in self.components: return self.ref(cname)
            self.components[cname] = {'type': 'object'}
            ctx = Ctx(f, {})
            obj = self.ev.deref(self.ev.ev(args[0], ctx))
            opts = self.ev.deref(self.ev.ev(args[1], ctx)) if len(args) > 1 else None
            if isinstance(obj, ObjV):
                self.components[cname] = self.sequelize_attributes(obj, ctx, cname_src, opts, f.evidence(n, 'sequelize-model-init'))
            else:
                self.components[cname] = unknown('sequelize-attributes')
            return self.ref(cname)
        return build


def _zod_calls(root, calls):
    """Keep namespaces that change the meaning of the first constructor."""
    if isinstance(root, ExtV) and root.path and root.path[-1] in ('iso', 'coerce') and calls:
        return [(root.path[-1] + '.' + calls[0][0], calls[0][1])] + calls[1:]
    return calls


def _returned(node):
    """code-worker: the value an arrow function returns: `() => X` or `() => { return X; }`."""
    if node is None or node.type not in ('arrow_function', 'function_expression', 'function'):
        return None
    body = node.child_by_field_name('body')
    if body is None or body.type != 'statement_block':
        return body
    for statement in body.named_children:
        if statement.type == 'return_statement' and statement.named_children:
            return statement.named_children[0]
    return None
