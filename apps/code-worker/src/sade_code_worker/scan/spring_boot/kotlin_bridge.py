"""Kotlin -> Java declaration skeleton, line for line, so the Spring analysis runs unchanged on Kotlin controllers.

Only what the analysis reads is emitted: package/imports, annotations (use-site targets dropped), classes, interfaces,
enums, annotation classes, objects and companion objects (members become static), primary-constructor properties,
properties, function signatures, and return/throw statements and typed locals of function bodies. Every fragment is
placed on the line where it appears in the Kotlin file, so evidence (file:line) points at the Kotlin source.
Kotlin facts Java lacks are kept as marker annotations: KotlinNullable (T?), KotlinDefault (parameter has a default),
KotlinRequired (non-null constructor property without default: required for Jackson's Kotlin module).
"""
import re

import tree_sitter as ts
import tree_sitter_kotlin as tsk

KOTLIN = ts.Language(tsk.language())
TYPE_MAP = {'Int': 'Integer', 'Long': 'Long', 'Short': 'Short', 'Byte': 'Byte', 'Double': 'Double', 'Float': 'Float',
            'Boolean': 'Boolean', 'Char': 'Character', 'Any': 'Object', 'Unit': 'void', 'Nothing': 'void',
            'MutableList': 'List', 'MutableMap': 'Map', 'MutableSet': 'Set', 'MutableCollection': 'Collection',
            'Sequence': 'List', 'Flow': 'Flux', 'Deferred': 'Mono', 'IntArray': 'int[]', 'LongArray': 'long[]',
            'ByteArray': 'byte[]', 'DoubleArray': 'double[]', 'BooleanArray': 'boolean[]', 'CharSequence': 'String'}
DECLS = ('class_declaration', 'object_declaration')


def t(node, src):
    return src[node.start_byte:node.end_byte].decode('utf-8', 'replace') if node is not None else ''


def kids(node, *types):
    return [c for c in node.named_children if not types or c.type in types]


def first(node, *types):
    return next((c for c in node.named_children if c.type in types), None)


class Bridge:
    def __init__(self, src, package_members, holder):
        self.src = src
        self.lines = [''] * (src.count(b'\n') + 2)
        self.members = package_members          # {package: {member: holder class}}
        self.holder = holder                    # this file's top-level holder class name
        self.aliases = {}
        self.package = ''

    # ---------- emission ----------
    def put(self, row, text):
        while row >= len(self.lines): self.lines.append('')
        self.lines[row] += (' ' if self.lines[row] else '') + text

    def put_block(self, row, text):
        for i, part in enumerate(text.split('\n')):
            self.put(row + i, part)

    def output(self):
        return '\n'.join(self.lines).encode('utf-8')

    # ---------- types ----------
    def jtype(self, node, nullable_box=None):
        if node is None: return 'Object'
        s = self.src
        if node.type == 'nullable_type':
            if nullable_box is not None: nullable_box.append(True)
            return self.jtype(kids(node)[0])
        if node.type == 'user_type':
            parts, args = [], ''
            for c in node.named_children:
                if c.type == 'identifier': parts.append(t(c, s))
                elif c.type == 'type_arguments':
                    items = []
                    for p in kids(c, 'type_projection'):
                        inner = [x for x in p.named_children if x.type not in ('type_projection_modifiers', 'variance_modifier')]
                        items.append(self.box(self.jtype(inner[-1])) if inner else '?')
                    args = '<' + ', '.join(items) + '>'
            name = '.'.join(parts)
            name = self.aliases.get(name, name)
            if name == 'Array' and args: return args[1:-1] + '[]'
            mapped = TYPE_MAP.get(name, name)
            if mapped.endswith('[]'): return mapped
            return mapped + args
        if node.type in ('function_type',): return 'Object'
        if node.type == 'parenthesized_type': return self.jtype(kids(node)[0], nullable_box)
        inner = kids(node)
        return self.jtype(inner[0], nullable_box) if inner else 'Object'

    def box(self, java_type):
        return {'void': 'Void', 'int[]': 'int[]'}.get(java_type, java_type)

    # ---------- expressions (annotation arguments, returns) ----------
    def expr(self, node):
        s = self.src
        if node is None: return 'null'
        tp = node.type
        if tp == 'string_literal':
            return self.template(node)
        if tp in ('collection_literal',):
            return '{' + ', '.join(self.expr(c) for c in node.named_children) + '}'
        if tp == 'call_expression':
            callee = node.named_children[0]
            args = first(node, 'value_arguments')
            name = t(callee, s)
            if name in ('arrayOf', 'listOf', 'setOf', 'mutableListOf'):
                return '{' + ', '.join(self.expr(self.arg_value(a)) for a in kids(args, 'value_argument')) + '}' if args else '{}'
            arglist = '(' + ', '.join(self.expr(self.arg_value(a)) for a in kids(args, 'value_argument')) + ')' if args else '()'
            if callee.type == 'identifier' and name[:1].isupper():
                return 'new ' + name + arglist
            return self.expr(callee) + arglist
        if tp == 'navigation_expression':
            parts = node.named_children
            if len(parts) == 2 and t(parts[1], s) == 'class':
                return self.expr(parts[0]) + '.class'
            return self.expr(parts[0]) + '.' + t(parts[-1], s)
        if tp == 'callable_reference':
            text_ = t(node, s)
            return text_.replace('::class.java', '.class').replace('::class', '.class').replace('::', '::')
        if tp == 'parenthesized_expression':
            return '(' + self.expr(kids(node)[0]) + ')'
        if tp == 'additive_expression':
            return ' + '.join(self.expr(c) for c in node.named_children)
        if tp == 'unary_expression' or tp == 'postfix_expression':
            inner = kids(node)
            return self.expr(inner[0]) if inner else t(node, s).rstrip('!')
        if tp == 'annotation':
            return self.annotation(node)
        if tp == 'elvis_expression':
            return self.expr(kids(node)[0])
        if tp == 'if_expression':
            branches = [c for c in node.named_children if c.type not in ('parenthesized_expression',)]
            return self.expr(branches[1]) if len(branches) > 1 else 'null'
        raw = t(node, s)
        raw = re.split(r'\?:', raw)[0].strip()
        raw = raw.replace('!!', '').replace('?.', '.')
        raw = re.sub(r'::class(\.java)?', '.class', raw)
        return raw

    def arg_value(self, value_argument):
        named = [c for c in value_argument.named_children]
        return named[-1] if named else None

    def template(self, node):
        """Kotlin string template -> Java concatenation: "$BASE/users" -> BASE + "/users"; "${A.B}/x" -> A.B + "/x"."""
        s = self.src
        out, buf, dollar, unicode = [], '', False, False
        def flush():
            nonlocal buf
            if buf: out.append(java_string(buf)); buf = ''
        for c in node.children:
            if c.type in ('"', '"""'): continue
            if c.type == 'escape_sequence':      # "\${key}" is the literal text ${key} (a Spring placeholder), not an expression
                if dollar: buf += '$'; dollar = False
                buf += kotlin_unescape(t(c, s)); continue
            if c.type == 'string_content':
                text_ = t(c, s)
                if text_ == '\\u' and not dollar:       # the grammar splits "\u0041" into '\u' + '0041..'
                    unicode = True; continue
                if unicode:
                    unicode = False
                    if re.match(r'[0-9a-fA-F]{4}', text_): buf += chr(int(text_[:4], 16)); text_ = text_[4:]
                    else: buf += '\\u'
                    if not text_: continue
                if dollar:
                    dollar = False
                    m = re.match(r'([A-Za-z_]\w*)(.*)', text_, re.S)
                    if m:
                        flush(); out.append(m.group(1)); buf += m.group(2); continue
                    buf += '$'
                if text_ == '$':
                    dollar = True; continue
                pieces = re.split(r'(?<!\\)\$([A-Za-z_]\w*)', text_)
                for i, piece in enumerate(pieces):
                    if i % 2: flush(); out.append(piece)
                    else: buf += piece.replace('\\$', '$')
            elif c.is_named:
                flush()
                inner = kids(c)
                out.append(self.expr(inner[0]) if inner else t(c, s).strip('${}'))
        if dollar: buf += '$'
        flush()
        return ' + '.join(out) if out else '""'

    def annotation(self, node):
        s = self.src
        target = first(node, 'use_site_target')
        body = first(node, 'constructor_invocation', 'user_type')
        if body is None: return ''
        if body.type == 'user_type':
            return '@' + self.jtype(body)
        name = self.jtype(first(body, 'user_type'))
        args = first(body, 'value_arguments')
        rendered, positional = [], []
        for a in kids(args, 'value_argument') if args else []:
            named = a.named_children
            if len(named) == 2 and named[0].type == 'identifier':
                rendered.append(t(named[0], s) + ' = ' + self.annotation_value(named[1]))
            elif named:
                positional.append(self.annotation_value(named[-1]))
        if positional:
            rendered.insert(0, 'value = ' + (positional[0] if len(positional) == 1 else '{' + ', '.join(positional) + '}'))
        return '@' + name + ('(' + ', '.join(rendered) + ')' if rendered else '')

    def annotation_value(self, node):
        """Annotation argument: Kotlin writes nested annotations without '@' (`JsonSubTypes.Type(value = A::class)`)
        and arrays as [..] / arrayOf(..); Java needs `@JsonSubTypes.Type(value = A.class)` and {..}."""
        s = self.src
        if node is None: return 'null'
        if node.type == 'collection_literal':
            return '{' + ', '.join(self.annotation_value(c) for c in node.named_children) + '}'
        if node.type == 'call_expression':
            callee = node.named_children[0]
            name = t(callee, s)
            args = first(node, 'value_arguments')
            values = kids(args, 'value_argument') if args else []
            if name in ('arrayOf', 'listOf', 'setOf', 'mutableListOf'):
                return '{' + ', '.join(self.annotation_value(self.arg_value(a)) for a in values) + '}'
            if callee.type in ('identifier', 'navigation_expression') and name.rsplit('.', 1)[-1][:1].isupper():
                rendered, positional = [], []
                for a in values:
                    named = a.named_children
                    if len(named) == 2 and named[0].type == 'identifier':
                        rendered.append(t(named[0], s) + ' = ' + self.annotation_value(named[1]))
                    elif named:
                        positional.append(self.annotation_value(named[-1]))
                if positional:
                    rendered.insert(0, 'value = ' + (positional[0] if len(positional) == 1 else '{' + ', '.join(positional) + '}'))
                return '@' + name + '(' + ', '.join(rendered) + ')'
        return self.expr(node)

    def modifiers(self, node):
        anns, mods = [], set()
        m = first(node, 'modifiers')
        for c in (m.named_children if m else []):
            if c.type == 'annotation':
                a = self.annotation(c)
                if a: anns.append(a)
            else:
                mods.add(t(c, self.src))
        return anns, mods

    # ---------- declarations ----------
    def file(self, root):
        s = self.src
        holders = []
        for c in root.named_children:
            if c.type == 'package_header':
                self.package = t(first(c, 'qualified_identifier', 'identifier'), s)
                self.put(c.start_point[0], 'package ' + self.package + ';')
        own = self.members.get(self.package, {})
        for holder in sorted(set(own.values())):
            self.put(0, 'import static ' + (self.package + '.' if self.package else '') + holder + '.*;')
        for c in root.named_children:
            if c.type == 'import':
                q = t(first(c, 'qualified_identifier'), s)
                alias = [x for x in c.named_children if x.type == 'identifier']
                star = '*' in t(c, s).split(q, 1)[-1]
                pkg, _, last = q.rpartition('.')
                if star:
                    self.put(c.start_point[0], 'import ' + q + '.*;')
                    for holder in sorted(set(self.members.get(q, {}).values())):
                        self.put(c.start_point[0], 'import static ' + q + '.' + holder + '.*;')
                elif last in self.members.get(pkg, {}):
                    self.put(c.start_point[0], 'import static ' + pkg + '.' + self.members[pkg][last] + '.' + last + ';')
                else:
                    self.put(c.start_point[0], 'import ' + q + ';')
                    if alias: self.aliases[t(alias[-1], s)] = q
        top_props = [c for c in root.named_children if c.type == 'property_declaration']
        if top_props:
            row = top_props[0].start_point[0]
            self.put(row, 'final class ' + self.holder + ' {')
            for p in top_props: self.property(p, static=True)
            self.put(top_props[-1].end_point[0], '}')
        pending = []
        for c in root.named_children:
            if c.type == 'annotated_expression':
                pending += self.loose_annotations(c); continue
            if c.type in ('class_declaration', 'object_declaration'):
                self.declaration(c, nested=False, extra=pending)
                pending = []
            elif c.type == 'block_comment' and t(c, s).startswith('/**'):
                self.put_block(c.start_point[0], t(c, s))
            elif c.type == 'function_declaration':
                pass   # top-level functions are not Spring handlers

    def loose_annotations(self, node):
        """`@A\n@B("x")\nclass C` can parse as annotated_expression(annotation, parenthesized_expression ...):
        rebuild the annotations (with their argument) and emit them on their own lines."""
        out, cur = [], node
        while cur is not None and cur.type == 'annotated_expression':
            ann_node = first(cur, 'annotation')
            rest = [c for c in cur.named_children if c is not ann_node]
            text_ = self.annotation(ann_node) if ann_node is not None else ''
            nxt = rest[0] if rest else None
            if nxt is not None and nxt.type == 'parenthesized_expression' and text_ and '(' not in text_:
                inner = kids(nxt)
                text_ += '(value = ' + (self.expr(inner[0]) if inner else '""') + ')'
                nxt = None
            if text_: out.append((ann_node.start_point[0], text_))
            cur = nxt
        return out

    def declaration(self, node, nested, static=False, extra=()):
        s = self.src
        for row_, text_ in extra:
            self.put(row_, text_)
        anns, mods = self.modifiers(node)
        name = t(first(node, 'identifier'), s)
        keywords = {c.type for c in node.children if not c.is_named}
        kind = 'object' if node.type == 'object_declaration' else 'interface' if 'interface' in keywords else \
               'enum' if 'enum' in mods else 'annotation' if 'annotation' in mods else 'class'
        row = node.start_point[0]
        tps = first(node, 'type_parameters')
        generics = '<' + ', '.join(t(first(p, 'identifier'), s) for p in kids(tps, 'type_parameter')) + '>' if tps else ''
        extends, implements = None, []
        for d in kids(first(node, 'delegation_specifiers') or node, 'delegation_specifier') if first(node, 'delegation_specifiers') else []:
            inv = first(d, 'constructor_invocation')
            if inv is not None: extends = self.jtype(first(inv, 'user_type'))
            else:
                ut = first(d, 'user_type')
                if ut is not None: implements.append(self.jtype(ut))
        anns = anns + (['@KotlinSealed'] if 'sealed' in mods else []) + (['@KotlinValueClass'] if mods & {'value', 'inline'} else [])
        prefix = ' '.join(anns + ['public'] + (['static'] if nested else []) + (['abstract'] if mods & {'abstract', 'sealed'} else []))
        if kind == 'annotation':
            self.put(row, prefix + ' @interface ' + name + ' {')
            for p in kids(first(first(node, 'primary_constructor') or node, 'class_parameters') or node, 'class_parameter'):
                panns, _ = self.modifiers(p)
                ptype = self.jtype(first(p, 'user_type', 'nullable_type'))
                default = default_value(p)
                self.put(p.start_point[0], ' '.join(panns) + ' ' + ptype + ' ' + t(first(p, 'identifier'), s) + '()' +
                         (' default ' + self.annotation_value(default) if default is not None else '') + ';')
            self.put(node.end_point[0], '}')
            return
        if kind == 'enum':
            self.put(row, prefix + ' enum ' + name + ' {')
            body = first(node, 'enum_class_body')
            entries = kids(body, 'enum_entry') if body else []
            rendered = []
            for e in entries:
                eanns, _ = self.modifiers(e)
                args = first(e, 'value_arguments')
                arglist = '(' + ', '.join(self.expr(self.arg_value(a)) for a in kids(args, 'value_argument')) + ')' if args else ''
                rendered.append((e.start_point[0], ' '.join(eanns + [t(first(e, 'identifier'), s) + arglist])))
            for i, (r, text_) in enumerate(rendered):
                self.put(r, text_ + (',' if i < len(rendered) - 1 else ';'))
            if not rendered: self.put(row, ';')
            ctor_params = []
            for p in kids(first(first(node, 'primary_constructor') or node, 'class_parameters') or node, 'class_parameter'):
                self.class_parameter(p, data=False)
                ctor_params.append(self.jtype(first(p, 'user_type', 'nullable_type', 'function_type')) + ' ' + t(first(p, 'identifier'), s))
            if ctor_params:      # lets @JsonValue on a constructor property map each constant's argument (J16)
                self.put(row, name + '(' + ', '.join(ctor_params) + ') { }')
            if body: self.body(body, kind)
            self.put(node.end_point[0], '}')
            return
        head = prefix + (' interface ' if kind == 'interface' else ' final class ' if kind == 'object' else ' class ') + name + generics
        if kind == 'interface' and implements: head += ' extends ' + ', '.join(implements)
        else:
            if extends: head += ' extends ' + extends
            if implements: head += ' implements ' + ', '.join(implements)
        self.put(row, head + ' {')
        data = 'data' in mods
        ctor = first(node, 'primary_constructor')
        params_node = (first(ctor, 'class_parameters') or ctor) if ctor else None
        for p in params_node.named_children if params_node is not None else []:
            if p.type == 'block_comment' and t(p, s).startswith('/**'):
                self.put_block(p.start_point[0], t(p, s))
            elif p.type == 'class_parameter':
                self.class_parameter(p, data=data or kind == 'class')
        body = first(node, 'class_body')
        if body: self.body(body, kind, static_members=(kind == 'object'))
        self.put(node.end_point[0], '}')

    def class_parameter(self, p, data):
        s = self.src
        panns, pmods = self.modifiers(p)
        keywords = {c.type for c in p.children if not c.is_named}
        if not ({'val', 'var'} & keywords): return          # plain constructor argument, not a property
        box = []
        ptype = self.jtype(first(p, 'user_type', 'nullable_type', 'function_type'), box)
        has_default = default_value(p) is not None       # `= false` parses as an identifier: look for the '=' token
        markers = []
        if box: markers.append('@KotlinNullable')
        elif not has_default and data: markers.append('@KotlinRequired')
        if has_default: markers.append('@KotlinDefault')
        vis = 'private' if 'private' in pmods else 'public'
        self.put(p.start_point[0], ' '.join(panns + markers + [vis, ptype, t(first(p, 'identifier'), s)]) + ';')

    def body(self, body, kind, static_members=False):
        s = self.src
        for c in body.named_children:
            if c.type == 'annotated_expression':
                for row_, text_ in self.loose_annotations(c): self.put(row_, text_)
                continue
            if c.type == 'block_comment' and t(c, s).startswith('/**'):
                self.put_block(c.start_point[0], t(c, s))
            elif c.type == 'property_declaration':
                self.property(c, static=static_members)
            elif c.type == 'function_declaration':
                self.function(c, interface=(kind == 'interface'), static=static_members)
            elif c.type == 'companion_object':
                inner = first(c, 'class_body')
                if inner: self.body(inner, kind, static_members=True)
            elif c.type in ('class_declaration', 'object_declaration'):
                self.declaration(c, nested=True)

    def property(self, p, static=False):
        s = self.src
        anns, mods = self.modifiers(p)
        var = first(p, 'variable_declaration')
        if var is None: return
        box = []
        declared = first(var, 'user_type', 'nullable_type')
        value = [c for c in p.named_children if c.type not in ('modifiers', 'variable_declaration', 'property_delegate', 'getter', 'setter')]
        jtype = self.jtype(declared, box) if declared is not None else ('String' if value and value[0].type == 'string_literal' else 'Object')
        keywords = {c.type for c in p.children if not c.is_named}
        final = 'val' in keywords or 'const' in mods
        parts = anns + (['@KotlinNullable'] if box else []) + ['private' if 'private' in mods else 'public'] + \
                (['static'] if static or 'const' in mods else []) + (['final'] if final else []) + [jtype, t(first(var, 'identifier'), s)]
        init = (' = ' + self.expr(value[0])) if value and final else ''
        self.put(p.start_point[0], ' '.join(parts) + init + ';')

    def function(self, f, interface=False, static=False):
        s = self.src
        anns, mods = self.modifiers(f)
        name = t(first(f, 'identifier'), s)
        params, pending = [], []
        plist = first(f, 'function_value_parameters')
        for c in plist.named_children if plist else []:
            if c.type == 'parameter_modifiers':
                pending = [self.annotation(a) for a in kids(c, 'annotation')]
            elif c.type == 'parameter':
                box = []
                ptype = self.jtype(first(c, 'user_type', 'nullable_type', 'function_type'), box)
                markers = (['@KotlinNullable'] if box else [])
                params.append(' '.join([a for a in pending if a] + markers + [ptype, t(first(c, 'identifier'), s)]))
                pending = []
            elif c.type == 'parameter_with_optional_type':
                params.append('Object ' + t(first(c, 'identifier'), s))
        # defaults: "name: T = x" parses as parameter followed by an expression sibling
        if plist is not None:
            names = [t(first(c, 'identifier'), s) for c in plist.named_children if c.type == 'parameter']
            i = -1
            for c in plist.named_children:
                if c.type == 'parameter': i += 1
                elif c.type not in ('parameter_modifiers',) and i >= 0 and i < len(params) and '@KotlinDefault' not in params[i]:
                    params[i] = '@KotlinDefault ' + params[i]
        ret_node = next((c for c in f.named_children if c.type in ('user_type', 'nullable_type', 'function_type')), None)
        body = first(f, 'function_body')
        ret = self.jtype(ret_node) if ret_node is not None else None
        statements = []
        if body is not None:
            block = first(body, 'block')
            if block is None:
                expr = kids(body)
                if expr:
                    statements.extend((v.start_point[0], 'return ' + self.expr(v) + ';')
                                      for v in self.branch_values(expr[0]))
                    if ret is None:
                        guessed = t(expr[0], s)
                        ret = 'ResponseEntity<?>' if guessed.startswith('ResponseEntity') else 'Object'
            else:
                self.statements(block, statements)
        if body is not None:
            # throws inside expressions (`x ?: throw NotFound()`, `require(...) ?: throw ...`) keep their exception
            for m in re.finditer(r'throw\s+([A-Z][\w.]*)\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)', t(body, s)):
                stmt = 'throw new ' + m.group(1) + '(' + m.group(2) + ');'
                if not any(text == stmt for _, text in statements):
                    statements.append((body.start_point[0] + t(body, s)[:m.start()].count('\n'), stmt))
        if ret is None: ret = 'void'
        vis = 'private' if 'private' in mods else 'protected' if 'protected' in mods else 'public'
        header = ' '.join(anns + [vis] + (['static'] if static else []) + (['abstract'] if interface and body is None and False else [])
                          + [ret, name]) + '(' + ', '.join(params) + ')'
        if body is None:
            self.put(f.start_point[0], header + ';')
        else:
            self.put(f.start_point[0], header + ' {')
            for row, statement in statements:
                self.put(row, statement)
            self.put(f.end_point[0], '}')

    def branch_values(self, node, depth=0):
        """Result expressions of `if`/`when`/`try` used as a value (`return when { a -> ok(x); else -> notFound() }`):
        one Java `return` per branch, so every branch's status and body type is seen."""
        if node is None or depth > 8: return []
        tp = node.type
        if tp == 'when_expression':
            out = []
            for e in kids(node, 'when_entry'):
                body = e.named_children[-1] if e.named_children else None
                out += self.branch_values(body, depth + 1)
            return out
        if tp == 'if_expression':
            out = []
            for b in node.named_children[1:]:
                out += self.branch_values(b, depth + 1)
            return out
        if tp == 'try_expression':
            out = []
            for b in node.named_children:
                if b.type == 'block': out += self.branch_values(b, depth + 1)
                elif b.type == 'catch_block':
                    inner = first(b, 'block')
                    if inner is not None: out += self.branch_values(inner, depth + 1)
            return out
        if tp in ('control_structure_body', 'block', 'statements'):
            inner = [c for c in node.named_children if c.type not in ('line_comment', 'block_comment')]
            return self.branch_values(inner[-1], depth + 1) if inner else []
        if tp == 'jump_expression':          # `else -> throw X()`: the throw is collected separately
            return []
        if tp == 'parenthesized_expression':
            inner = kids(node)
            return self.branch_values(inner[0], depth + 1) if inner else []
        return [node]

    def early_returns(self, node, out):
        """`val x = f() ?: return notFound().build()`: a return inside an expression (not a lambda's own return)."""
        todo = [node]
        while todo:
            n = todo.pop()
            if n.type in ('lambda_literal', 'anonymous_function', 'function_declaration', 'class_declaration', 'object_literal',
                          'block', 'control_structure_body'):
                continue
            if n.type in ('jump_expression', 'return_expression') and n is not node and re.match(r'return\b(?!@)', t(n, self.src)):
                inner = kids(n)
                for v in (self.branch_values(inner[0]) if inner else []):
                    out.append((v.start_point[0], 'return ' + self.expr(v) + ';'))
                continue
            todo.extend(reversed(n.named_children))

    def statements(self, block, out, depth=0):
        s = self.src
        if depth > 6: return
        for c in block.named_children:
            if c.type not in ('return_expression', 'jump_expression'): self.early_returns(c, out)
            if c.type == 'property_declaration':
                var = first(c, 'variable_declaration')
                declared = first(var, 'user_type', 'nullable_type') if var is not None else None
                value = [x for x in c.named_children if x.type not in ('modifiers', 'variable_declaration')]
                if var is not None:
                    jt = self.jtype(declared) if declared is not None else 'var'
                    out.append((c.start_point[0], jt + ' ' + t(first(var, 'identifier'), s) +
                                (' = ' + self.expr(value[0]) if value else '') + ';'))
            elif c.type == 'return_expression' or (c.type == 'jump_expression' and t(c, s).startswith('return')):
                inner = kids(c)
                if not inner: out.append((c.start_point[0], 'return;'))
                for v in (self.branch_values(inner[0]) if inner else []):
                    out.append((v.start_point[0], 'return ' + self.expr(v) + ';'))
            elif c.type == 'jump_expression' and t(c, s).startswith('throw'):
                inner = kids(c)
                out.append((c.start_point[0], 'throw ' + (self.expr(inner[0]) if inner else 'null') + ';'))
            elif c.type == 'call_expression':
                out.append((c.start_point[0], self.expr(c) + ';'))
            else:
                for inner in c.named_children:
                    if inner.type in ('block', 'control_structure_body', 'if_expression', 'when_expression', 'when_entry', 'try_expression'):
                        sub = []
                        self.statements(inner, sub, depth + 1)
                        out.extend(sub)
                if c.type in ('if_expression', 'when_expression', 'try_expression', 'control_structure_body', 'when_entry'):
                    sub = []
                    self.statements(c, sub, depth + 1)
                    out.extend(x for x in sub if x not in out)


def kotlin_unescape(raw):
    if raw.startswith('\\u') and len(raw) == 6:
        try: return chr(int(raw[2:], 16))
        except ValueError: return raw
    return {'\\t': '\t', '\\b': '\b', '\\n': '\n', '\\r': '\r'}.get(raw, raw[1:])


def has_real_error(root):
    """tree-sitter-kotlin flags a one-line body (`object A { const val X = 1 }`) with an invisible zero-width error although the
    tree is complete; only ERROR / MISSING nodes present in the tree are syntax the grammar did not parse."""
    return error_count(root) > 0


def default_value(p):
    """The default-value expression of a Kotlin parameter (`x: T = <expr>`), or None."""
    seen = False
    for c in p.children:
        if seen and c.is_named: return c
        if c.type == '=': seen = True
    return None


DECL_MODIFIERS = re.compile(rb'^((?:(?:abstract|open|sealed|data|enum|inner|annotation|value|inline|private|public|internal|protected|final|override|suspend)\s+)*)(?=(?:class|interface|object|fun)\b)')


def repair(data, parser):
    """J2: tree-sitter-kotlin reads `@A\n@B("x")\nabstract class C {..}` (annotations on their own lines, then a modifier) as an
    annotated *expression*: the class disappears and its annotations stick to the next class. Moving the modifiers in front of
    the annotations parses correctly. Edits keep every newline, so line numbers (evidence) are unchanged."""
    for _ in range(8):
        root = parser.parse(data).root_node
        edits, todo = [], [root]
        while todo:
            n = todo.pop()
            if n.type == 'annotated_expression':
                inner = n
                while inner is not None and inner.type == 'annotated_expression':
                    rest = [c for c in inner.named_children if c.type != 'annotation']
                    inner = rest[-1] if rest else None
                if inner is not None:
                    m = DECL_MODIFIERS.match(data[inner.start_byte:inner.end_byte])
                    if m:
                        edits.append((n.start_byte, inner.start_byte, m.group(1)))
                        continue
            todo.extend(n.children)
        if not edits: break
        for start, mod_start, mods in sorted(edits, reverse=True):
            # without a modifier to move, `public` (Kotlin's default visibility) anchors the declaration the same way
            moved = (re.sub(rb'\s+', b' ', mods).strip() or b'public') + b' '
            blank = re.sub(rb'[^\n]', b' ', mods)
            data = data[:start] + moved + data[start:mod_start] + blank + data[mod_start + len(mods):]
    return space_semicolons(data, parser)


def error_count(root):
    count, todo = 0, [root]
    while todo:
        n = todo.pop()
        if n.is_error or n.is_missing: count += 1
        todo.extend(c for c in n.children if c.has_error)
    return count


def space_semicolons(data, parser):
    """J2-24: tree-sitter-kotlin loses a one-line body whose last member is not followed by `;` (`object H { const val X = 1 }`
    followed by another declaration) or that separates members with `;` directly after a type (`{ fun a(): X; fun b(): Y? }`),
    and the declarations after it. Inside ERROR nodes only (outside strings and comments), `}` closing a member on the same
    line gets a `;` before it and a `;` gets a space before it: both are no-ops in Kotlin, and no newline is added, so lines
    (evidence) are unchanged. A rewrite is kept only when the parse has fewer errors."""
    for _ in range(4):
        root = parser.parse(data).root_node
        before = error_count(root)
        if not before: return data
        spots, todo = {}, [root]
        while todo:
            n = todo.pop()
            if not n.is_error:
                todo.extend(c for c in n.children if c.has_error); continue
            skip, stack = bytearray(n.end_byte - n.start_byte), [n]
            while stack:
                m = stack.pop()
                if m.type in ('string_literal', 'multiline_string_literal', 'character_literal', 'line_comment', 'multiline_comment', 'block_comment'):
                    skip[m.start_byte - n.start_byte:m.end_byte - n.start_byte] = b'\1' * (m.end_byte - m.start_byte); continue
                stack.extend(m.children)
            for i in (m.start() + n.start_byte for m in re.finditer(rb'[;}]', data[n.start_byte:n.end_byte])):
                if skip[i - n.start_byte]: continue
                j = i - 1
                while j >= 0 and data[j] in b' \t': j -= 1
                prev = data[j:j + 1] if j >= 0 else b''
                if data[i] == 59 and j == i - 1: spots[i] = b' '          # `;` right after a token
                elif data[i] == 125 and prev not in (b'{', b';', b'}', b'\n', b''): spots[i] = b'; '
        if not spots: return data
        fixed = data
        for i in sorted(spots, reverse=True): fixed = fixed[:i] + spots[i] + fixed[i:]
        if error_count(parser.parse(fixed).root_node) >= before: return data
        data = fixed
    return data


def java_string(text_):
    return '"' + text_.replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n') + '"'


def prepass(path_bytes):
    """{package: {top_level_member: holder}} for constant lookups across Kotlin files."""
    parser = ts.Parser(KOTLIN)
    members = {}
    for path, data in path_bytes:
        data = repair(data, parser)
        root = parser.parse(data).root_node
        pkg = ''
        for c in root.named_children:
            if c.type == 'package_header':
                pkg = t(first(c, 'qualified_identifier', 'identifier'), data)
        holder = holder_name(path)
        for c in root.named_children:
            if c.type == 'property_declaration':
                var = first(c, 'variable_declaration')
                if var is not None: members.setdefault(pkg, {})[t(first(var, 'identifier'), data)] = holder
    return members


def holder_name(path):
    stem = re.sub(r'\W', '_', path.stem)
    return stem[:1].upper() + stem[1:] + 'Kt'


def to_java(path, data, members):
    parser = ts.Parser(KOTLIN)
    data = repair(data, parser)
    tree = parser.parse(data)
    bridge = Bridge(data, members, holder_name(path))
    bridge.file(tree.root_node)
    return bridge.output(), has_real_error(tree.root_node), data
