"""Bounded source-only Mongoose document serialization; raw components stay unchanged."""

import copy
import re

from .node_eval import ArrV, CallV, Const, Ctx, ExtV, FuncV, MemberV, ObjV
from .node_index import param_patterns, string_value, text
from .node_schema import unknown


DOCUMENT = 'x-sade-mongoose-document'
MODEL_DATA_METHODS = {'find', 'findOne', 'findById', 'create', 'insertMany', 'save', 'count', 'countDocuments',
                      'estimatedDocumentCount', 'distinct', 'aggregate', 'exists', 'deleteOne', 'deleteMany',
                      'updateOne', 'updateMany', 'replaceOne', 'bulkWrite', 'bulkSave', 'findByIdAndDelete',
                      'findByIdAndUpdate', 'findByIdAndRemove', 'findOneAndDelete', 'findOneAndRemove',
                      'findOneAndReplace', 'findOneAndUpdate'}


class MongooseSerialization:
    def __init__(self, schemas):
        self.sc = schemas
        self.ev = schemas.ev
        self.options = {}

    def document(self, schema):
        if schema.get('x-sade-unknown'): return schema
        component = schema.get('$ref', '').rsplit('/', 1)[-1]
        if component not in self.sc.mongoose_models:
            evidence = schema.get('x-sade-evidence')
            component = next((name for name in self.sc.mongoose_models
                              if evidence and self.sc.components.get(name, {}).get('x-sade-evidence') == evidence), None)
        return {**schema, DOCUMENT: component} if component else schema

    def is_document(self, schema):
        return isinstance(schema, dict) and (DOCUMENT in schema or any(
            self.is_document(child) for key in ('anyOf', 'oneOf', 'allOf') for child in schema.get(key, [])))

    def contains_document(self, schema, depth=0):
        if not isinstance(schema, dict): return False
        if depth > 20 or self.is_document(schema): return True
        children = list(schema.get('properties', {}).values())
        if 'items' in schema: children.append(schema['items'])
        children.extend(child for key in ('anyOf', 'oneOf', 'allOf', 'prefixItems') for child in schema.get(key, []))
        return any(self.contains_document(child, depth + 1) for child in children)

    def serialize(self, schema, method='toJSON', depth=0):
        if not isinstance(schema, dict) or depth > 20: return unknown('mongoose-serialization-depth')
        if not self.contains_document(schema): return schema
        component = schema.get(DOCUMENT)
        out = {key: copy.deepcopy(value) for key, value in schema.items() if key != DOCUMENT}
        callback = None
        if component:
            options = self.model_options(component)
            if options is None: return unknown('mongoose-serialization-options-or-mutation')
            callback = options.get(method)
            if callback is False: return unknown('mongoose-serialization-transform')
            if callback is not None: out = copy.deepcopy(self.sc.deref(out))
        for key in ('anyOf', 'oneOf', 'allOf', 'prefixItems'):
            if key in out: out[key] = [self.serialize(child, method, depth + 1) for child in out[key]]
        if 'items' in out: out['items'] = self.serialize(out['items'], method, depth + 1)
        if 'properties' in out:
            out['properties'] = {key:self.serialize(child, method, depth + 1) for key,child in out['properties'].items()}
        return self.transform(callback, out) if callback is not None else out

    @staticmethod
    def identity(value):
        while isinstance(value, MemberV): value = value.base
        if isinstance(value, (CallV, ObjV, FuncV)) and value.node is not None:
            return value.file.rel, value.node.id
        return None

    def instance_identities(self, value, depth=0, seen=None):
        """Static source identities only; do not simulate a runtime heap or invoke helpers."""
        seen = set() if seen is None else seen
        value = self.ev.deref(value)
        if id(value) in seen: return set()
        if depth > 8: return None
        seen.add(id(value))
        if isinstance(value, MemberV) and self.primitive_member(value): return set()
        identities = {self.identity(value)} - {None}
        children = ([self.ev.obj_get(value, key) for key in value.props] if isinstance(value, ObjV)
                    else value.items if isinstance(value, ArrV) else [])
        for child in children:
            nested = self.instance_identities(child, depth + 1, seen)
            if nested is None: return None
            identities.update(nested)
        return identities

    def primitive_member(self, value):
        """Use source field constructors, not JSON types (ObjectId/Date also serialize as strings)."""
        path = []
        while isinstance(value, MemberV):
            path.insert(0, value.prop)
            value = self.ev.deref(value.base)
        model = None
        populated = set()
        queries = set()
        for _ in range(8):
            if not isinstance(value, CallV): return False
            callee = self.ev.deref(value.callee)
            if value.new:
                if self.sc.library_of(callee) == 'mongoose-model': model = callee
                break
            queries.add(self.identity(value))
            if not isinstance(callee, MemberV): return False
            base = self.ev.deref(callee.base)
            if self.sc.library_of(base) == 'mongoose-model':
                if callee.prop not in ('find', 'findOne', 'findById', 'create', 'insertMany'): return False
                if len(value.args) > 1:
                    if callee.prop not in ('find', 'findOne', 'findById') or len(value.args) != 2:
                        return False
                    if not self.primitive_projection(self.ev.ev(value.args[1], value.ctx)): return False
                if callee.prop in ('find', 'insertMany'):
                    if not path or not path.pop(0).isdigit(): return False
                if path and path[0] in populated: return False
                model = base
                break
            # A query transform or computed projection may replace a scalar with an object.
            args = [self.ev.deref(self.ev.ev(arg, value.ctx)) for arg in value.args]
            if callee.prop == 'exec':
                if args: return False
            elif callee.prop == 'lean':
                if args and (len(args) != 1 or not isinstance(args[0], Const)
                             or not isinstance(args[0].value, bool)): return False
            elif callee.prop == 'select':
                if len(args) != 1 or not self.primitive_projection(args[0]): return False
            elif callee.prop == 'populate':
                if (len(args) != 1 or not isinstance(args[0], Const) or not isinstance(args[0].value, str)
                        or not re.fullmatch(r'[A-Za-z_$][\w$]*', args[0].value)
                        or not path): return False
                populated.add(args[0].value)
            else: return False
            value = base
        if model is None or len(model.args) < 2: return False
        if self.query_receiver_changed(model.file, queries): return False
        component = self.sc.mongoose_model_ref(model).get('$ref', '').rsplit('/', 1)[-1]
        if component not in self.sc.mongoose_models or self.model_options(component) is None: return False
        schema = self.ev.deref(self.ev.ev(model.args[1], model.ctx))
        if not isinstance(schema, CallV) or self.sc.library_of(schema) != 'mongoose-schema' or not schema.args:
            return False
        field = self.ev.deref(self.ev.ev(schema.args[0], schema.ctx))
        for name in path:
            if not isinstance(field, ObjV) or not field.complete or name not in field.props: return False
            field = self.ev.deref(self.ev.obj_get(field, name))
        if isinstance(field, ObjV):
            # Accessors, casts and refs can replace the declared primitive with a mutable value.
            metadata = {'type', 'required', 'default', 'enum', 'match', 'minlength', 'maxlength',
                        'minLength', 'maxLength', 'min', 'max', 'lowercase', 'uppercase', 'trim',
                        'select', 'index', 'unique', 'sparse', 'immutable', 'validate', 'alias'}
            if not field.complete or 'type' not in field.props or set(field.props) - metadata: return False
            field = self.ev.deref(self.ev.obj_get(field, 'type'))
        return isinstance(field, ExtV) and field.module == 'global' and field.path in (
            ('String',), ('Number',), ('Boolean',))

    def query_receiver_changed(self, owner, queries):
        """An alias may configure a query outside the chain whose result we proved."""
        if not queries: return False
        for file in self.sc.ix.files.values():
            if file.service != owner.service or self.sc.ix.package_of(file.rel) != self.sc.ix.package_of(owner.rel): continue
            ctx = Ctx(file, {})
            stack = [file.root]
            while stack:
                node = stack.pop()
                stack.extend(node.named_children)
                if node.type != 'call_expression' or (file.rel, node.id) in queries: continue
                callee = self.ev.deref(self.ev.ev(node.child_by_field_name('function'), ctx))
                if not isinstance(callee, MemberV): continue
                receiver = self.ev.deref(callee.base)
                if self.identity(receiver) in queries: return True
        return False

    def primitive_projection(self, value):
        """Only include/exclude projections preserve a source field's scalar constructor."""
        value = self.ev.deref(value)
        if isinstance(value, Const) and isinstance(value.value, str):
            return bool(value.value.split()) and all(re.fullmatch(r'[-+]?[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*', key)
                                                    for key in value.value.split())
        if not isinstance(value, ObjV) or not value.complete: return False
        for key in value.props:
            flag = self.ev.deref(self.ev.obj_get(value, key))
            if (not re.fullmatch(r'[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*', key) or not isinstance(flag, Const)
                    or type(flag.value) not in (int, bool) or flag.value not in (0, 1)): return False
        return True

    def model_options(self, component):
        if component in self.options: return self.options[component]
        self.options[component] = None
        model = self.sc.mongoose_models[component]
        schema = self.ev.deref(self.ev.ev(model.args[1], model.ctx)) if len(model.args) > 1 else None
        if not isinstance(schema, CallV) or self.sc.library_of(schema) != 'mongoose-schema': return None
        opts = self.ev.deref(self.ev.ev(schema.args[1], schema.ctx)) if len(schema.args) > 1 else None
        if opts is not None and (not isinstance(opts, ObjV) or not opts.complete): return None
        roots = [model, schema, opts]
        result = {}
        for method in ('toJSON', 'toObject'):
            if opts is None or method not in opts.props: continue
            opt = self.ev.deref(self.ev.obj_get(opts, method))
            roots.append(opt)
            if not isinstance(opt, ObjV) or not opt.complete or set(opt.props) - {'transform'}:
                result[method] = False
                continue
            if 'transform' not in opt.props: continue
            callback = self.ev.deref(self.ev.obj_get(opt, 'transform'))
            roots.append(callback)
            if isinstance(callback, Const) and callback.value is False: continue
            result[method] = callback if isinstance(callback, FuncV) else False
        if self.mutated(model, schema, roots): return None
        self.options[component] = result
        return result

    def mutated(self, model, schema, roots):
        # shortcut: constructor options only; setter/plugin/opaque mutations invalidate this shape.
        identities = {self.identity(value) for value in roots} - {None}
        allowed = {self.identity(model), self.identity(schema)}
        owner = model.file
        for file in self.sc.ix.files.values():
            if file.service != owner.service or self.sc.ix.package_of(file.rel) != self.sc.ix.package_of(owner.rel): continue
            ctx = Ctx(file, {})
            stack = [file.root]
            while stack:
                node = stack.pop()
                stack.extend(node.named_children)
                target = None
                if node.type in ('assignment_expression', 'augmented_assignment_expression'):
                    target = node.child_by_field_name('left')
                elif node.type == 'update_expression' or (node.type == 'unary_expression' and
                        text(node.child_by_field_name('operator'), file.src) == 'delete'):
                    target = node.child_by_field_name('argument')
                if target is not None:
                    original = target
                    while target.type in ('member_expression', 'subscript_expression'):
                        if self.ev.is_exports_object(target, file):
                            if target != original and self.identity(self.ev.module_value(file)) in identities: return True
                            break
                        if self.identity(self.ev.deref(self.ev.ev(target, ctx))) in identities: return True
                        target = target.child_by_field_name('object')
                    if self.identity(self.ev.deref(self.ev.ev(target, ctx))) in identities: return True
                if node.type not in ('call_expression', 'new_expression'): continue
                if (file.rel, node.id) in allowed: continue
                fn = node.child_by_field_name('function') or node.child_by_field_name('constructor')
                callee = self.ev.deref(self.ev.ev(fn, ctx))
                if isinstance(callee, ExtV) and callee.module == 'mongoose' and callee.path[-1:] in (('plugin',), ('set',)):
                    return True
                if self.identity(callee) in identities:
                    if node.type == 'new_expression' and self.identity(callee) == self.identity(model): continue
                    # Model queries do not alter schema serialization options.
                    if not (isinstance(callee, MemberV) and self.identity(callee.base) == self.identity(model)
                            and callee.prop in MODEL_DATA_METHODS): return True
                for arg in self.ev.args_of(node):
                    if self.identity(self.ev.deref(self.ev.ev(arg, ctx))) in identities: return True
        return False

    def transform(self, callback, schema):
        unresolved = unknown('mongoose-serialization-transform')
        node, file = callback.node, callback.file
        if callback.is_bound or any(child.type in ('async', '*') for child in node.children): return unresolved
        params = param_patterns(node)
        if len(params) not in (2, 3) or any(pattern is None or pattern.type != 'identifier' or default is not None
                                          or decorators for _,pattern,_,default,decorators in params): return unresolved
        ret = text(params[1][1], file.src)
        body = node.child_by_field_name('body')
        if body is None or body.type != 'statement_block': return unresolved
        statements = [child for child in body.named_children if child.type != 'comment']
        if len(statements) > 32: return unresolved
        out = copy.deepcopy(schema)
        props = out.get('properties')
        if not isinstance(props, dict): return unresolved

        def field(expr):
            if expr is None or expr.type not in ('member_expression', 'subscript_expression'): return None
            base = expr.child_by_field_name('object')
            if base.type != 'identifier' or text(base, file.src) != ret: return None
            return text(expr.child_by_field_name('property'), file.src) if expr.type == 'member_expression' else string_value(expr.child_by_field_name('index'), file.src)

        for index, statement in enumerate(statements):
            if statement.type == 'return_statement':
                values = [child for child in statement.named_children if child.type != 'comment']
                if index != len(statements) - 1 or len(values) != 1 or text(values[0], file.src) != ret: return unresolved
                continue
            expression = statement.named_children[0] if statement.type == 'expression_statement' and statement.named_children else None
            if expression is None: return unresolved
            if expression.type == 'unary_expression' and text(expression.child_by_field_name('operator'), file.src) == 'delete':
                name = field(expression.child_by_field_name('argument'))
                if name is None: return unresolved
                props.pop(name, None)
                if 'required' in out: out['required'] = [key for key in out['required'] if key != name]
            elif expression.type == 'assignment_expression':
                name = field(expression.child_by_field_name('left'))
                value = expression.child_by_field_name('right')
                source = field(value)
                literal = {'string':'string', 'number':'number', 'true':'boolean', 'false':'boolean', 'null':'null'}.get(value.type)
                if name is None or (source not in props and literal is None): return unresolved
                props[name] = copy.deepcopy(props[source]) if source in props else {'type':literal}
            else: return unresolved
        return out
