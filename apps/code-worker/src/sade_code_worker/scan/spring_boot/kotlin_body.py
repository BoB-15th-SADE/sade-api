"""Kotlin function bodies -> Java statements, line for line, for the privacy taint (privacy_flows) to follow.

Each Kotlin statement becomes Java placed on its own line. What is not translated faithfully is never dropped silently:
it becomes `KotlinUntranslated.mark("<reason>");` on its line, which privacy_flows reads as an unresolved reason, so
an API whose path holds one is partial, never complete.

Translated: calls and chains, `a?.b` (as `a.b`), `a ?: b` (both may flow), `x!!`, string templates (concatenation),
val/var (constructor or declared type, else Java `var`), property assignment (as a setter), `m[k] = v` (put),
if/when/try as statements and values, for over collections and ranges, while, scope functions let/also/apply/run/with
and takeIf (inlined with their it/this binding), named arguments and defaults (by the callee declaration when known),
data class copy(..) (the receiver plus each argument as that member), extension functions declared in the scan
(static helpers taking the receiver first), other lambdas as Java lambdas.
Not translated (marked): coroutines (suspend, builders), inline reified generics, delegated locals, DSL builders,
labels and non-local returns, destructuring, object expressions, and anything else not listed above.
"""
import re

MARK = 'KotlinUntranslated.mark("{}");'
SCOPE = {'let', 'also', 'apply', 'run', 'takeIf', 'takeUnless'}
COROUTINES = {'runBlocking', 'launch', 'async', 'coroutineScope', 'supervisorScope', 'withContext', 'flow', 'channelFlow',
              'callbackFlow', 'produce', 'actor', 'withTimeout', 'withTimeoutOrNull', 'mono', 'flux', 'awaitAll'}
BUILDERS = {'buildString', 'buildList', 'buildMap', 'buildSet', 'sequence', 'iterator', 'html', 'bodyValue',
            'router', 'coRouter', 'beans', 'json', 'buildJsonObject', 'apply'}
COLLECTIONS = {'listOf': 'List.of', 'setOf': 'Set.of', 'mutableListOf': 'new ArrayList<>(List.of', 'arrayListOf':
               'new ArrayList<>(List.of', 'mutableSetOf': 'new HashSet<>(Set.of', 'hashSetOf': 'new HashSet<>(Set.of',
               'emptyList': 'List.of', 'emptySet': 'Set.of', 'emptyMap': 'Map.of', 'listOfNotNull': 'List.of',
               'arrayOf': 'List.of'}
MAPS = {'mapOf': 'Map.of', 'mutableMapOf': 'new HashMap<>(Map.of', 'hashMapOf': 'new HashMap<>(Map.of',
        'linkedMapOf': 'new LinkedHashMap<>(Map.of'}
OPS = {'===': '==', '!==': '!='}


class Untranslated(Exception):
    def __init__(self, reason='kotlin_statement_untranslated'):
        super().__init__(reason)
        self.reason = reason


def _t(node, src):
    return src[node.start_byte:node.end_byte].decode('utf-8', 'replace') if node is not None else ''


def _tokens(node):
    return [c.type for c in node.children if not c.is_named]


def setter(name):
    """Kotlin property `x` / `isX` -> its JVM setter setX."""
    if re.match(r'is[A-Z]', name): name = name[2:]
    return 'set' + name[:1].upper() + name[1:]


def _body_items(node):
    """Statements of a block / control_structure_body / lambda_literal / statements node (comments left out)."""
    if node is None: return []
    if node.type in ('block', 'control_structure_body', 'statements', 'lambda_literal'):
        out = []
        for c in node.named_children:
            if c.type in ('line_comment', 'block_comment', 'multiline_comment', 'lambda_parameters', 'label'): continue
            if c.type == 'statements': out += _body_items(c)
            else: out.append(c)
        return out
    return [node]


class Body:
    """Translate one function body. `signatures` (from prepass) gives parameter names of functions and constructors
    declared in the scan, the members of scanned classes, and extension functions."""

    def __init__(self, bridge, signatures, params, receiver=None):
        self.b, self.s = bridge, bridge.src
        self.sig = signatures or {}
        self.out = []                       # (row, text)
        self.scopes = [dict(params)]        # name -> kotlin simple type or None
        self.renames = [{}]
        self.this_bindings = []             # stack of (java expression, kotlin type) for apply/run/with
        self.receiver = receiver            # extension function: (java name, kotlin type)
        self.counter = 0
        self.package = bridge.package
        self.in_lambda = 0

    # ---------- helpers ----------
    def fresh(self, base):
        self.counter += 1
        return f'{base}$k{self.counter}'

    def emit(self, row, text):
        self.out.append((row, text))

    def mark(self, row, reason):
        self.emit(row, MARK.format(reason))

    def declare(self, name, ktype=None):
        self.scopes[-1][name] = ktype

    def local(self, name):
        return any(name in sc for sc in self.scopes)

    def local_type(self, name):
        for sc in reversed(self.scopes):
            if name in sc: return sc[name]
        return None

    def rename(self, name):
        for r in reversed(self.renames):
            if name in r: return r[name]
        return name

    def push(self):
        self.scopes.append({}); self.renames.append({})

    def pop(self):
        self.scopes.pop(); self.renames.pop()

    def members_of(self, ktype):
        return self.sig.get('members', {}).get(ktype)

    # ---------- statements ----------
    def block(self, node, value=None):
        """Statements of a block; `value` = how the last expression's value is used: None (dropped), 'return', or a
        java variable name it is assigned to."""
        items = _body_items(node)
        for i, c in enumerate(items):
            last = i == len(items) - 1
            self.statement(c, value if last else None)
        if not items and value not in (None, 'return'):
            self.emit(node.start_point[0], f'{value} = null;')

    def statement(self, c, value=None):
        row = c.start_point[0]
        before = len(self.out)
        try:
            self._statement(c, value)
        except Untranslated as e:
            del self.out[before:]
            self.fallback(c, value, e.reason)

    def fallback(self, c, value, reason):
        """An untranslated statement: its marker, plus (for the API analysis) the old declaration-level reading of a
        return / throw / typed local, which privacy_flows never trusts as complete because of the marker."""
        row = c.start_point[0]
        self.mark(row, reason)
        b = self.b
        if c.type == 'return_expression' or (value == 'return' and c.type not in ('property_declaration', 'assignment')):
            inner = c.named_children if c.type == 'return_expression' else [c]
            if inner and c.type not in ('jump_expression', 'throw_expression') and 'return@' not in _tokens(c):
                self.emit(row, 'return ' + b.expr(inner[0]) + ';')
        elif c.type in ('jump_expression', 'throw_expression') and _t(c, self.s).startswith('throw'):
            inner = c.named_children
            self.emit(row, 'throw ' + (b.expr(inner[0]) if inner else 'null') + ';')
        elif c.type == 'property_declaration':
            var = next((x for x in c.named_children if x.type == 'variable_declaration'), None)
            if var is not None:
                name = _t(next((x for x in var.named_children if x.type == 'identifier'), None), self.s)
                declared = next((x for x in var.named_children if x.type in ('user_type', 'nullable_type')), None)
                self.declare(name, None)
                self.emit(row, (b.jtype(declared) if declared is not None else 'Object') + ' ' + name + ' = null;')

    def _statement(self, c, value):
        s, tp, row = self.s, c.type, c.start_point[0]
        if tp == 'property_declaration':
            return self.local_property(c)
        if tp == 'assignment':
            return self.emit(row, self.assignment(c) + ';')
        if tp == 'return_expression':
            if 'return@' in _tokens(c) or self.in_lambda:
                raise Untranslated('kotlin_label_untranslated')
            inner = c.named_children
            if not inner: return self.emit(row, 'return;')
            return self.value_into(inner[0], 'return')
        if tp == 'call_expression' and _t(c.named_children[0], s) in ('error', 'TODO') and value is not None:
            return self.emit(row, 'throw ' + self.ex(c) + ';')
        if tp in ('jump_expression', 'throw_expression'):
            text = _t(c, s)
            if text.startswith('throw'):
                inner = c.named_children
                return self.emit(row, 'throw ' + (self.ex(inner[0]) if inner else 'null') + ';')
            if re.fullmatch(r'(break|continue)', text.strip()):
                return self.emit(row, text.strip() + ';')
            raise Untranslated('kotlin_label_untranslated')
        if tp == 'for_statement':
            return self.for_loop(c)
        if tp in ('while_statement', 'do_while_statement'):
            kids = c.named_children
            cond = next((k for k in kids if k.type not in ('block', 'control_structure_body')), None)
            body = next((k for k in kids if k.type in ('block', 'control_structure_body')), None)
            self.emit(row, 'while (' + self.ex(cond) + ') {')
            self.push(); self.block(body); self.pop()
            return self.emit(c.end_point[0], '}')
        if value is not None and tp in ('if_expression', 'when_expression', 'try_expression'):
            return self.value_into(c, value)
        if tp == 'if_expression':
            return self.if_statement(c, None)
        if tp == 'when_expression':
            return self.when_statement(c, None)
        if tp == 'try_expression':
            return self.try_statement(c, None)
        if tp == 'call_expression' and self.scope_call(c) is not None:
            return self.scope_statement(c, value)
        if value == 'return':
            return self.emit(row, 'return ' + self.ex(c) + ';')
        if value is not None:
            return self.emit(row, f'{value} = ' + self.ex(c) + ';')
        if tp in ('labeled_expression',):
            raise Untranslated('kotlin_label_untranslated')
        if tp in ('class_declaration', 'object_declaration', 'function_declaration', 'type_alias'):
            raise Untranslated('kotlin_local_declaration_untranslated')
        text = self.ex(c)
        if tp in ('call_expression', 'postfix_expression', 'prefix_expression') or (
                tp == 'unary_expression' and re.search(r'\+\+|--', _t(c, s))):
            return self.emit(row, text + ';')
        if not self.has_call(c):
            return                              # a bare name, literal or comparison: no effect, nothing flows
        self.emit(row, 'java.util.Objects.hash(' + text + ');')   # evaluated for its calls, value unused

    def has_call(self, node):
        todo = [node]
        while todo:
            n = todo.pop()
            if n.type == 'call_expression': return True
            todo.extend(n.named_children)
        return False

    def local_property(self, c):
        s, row = self.s, c.start_point[0]
        if any(x.type == 'property_delegate' for x in c.named_children):
            raise Untranslated('kotlin_delegated_property_untranslated')
        if any(x.type == 'multi_variable_declaration' for x in c.named_children):
            raise Untranslated('kotlin_destructuring_untranslated')
        var = next((x for x in c.named_children if x.type == 'variable_declaration'), None)
        if var is None: raise Untranslated()
        name = _t(next((x for x in var.named_children if x.type == 'identifier'), None), s)
        declared = next((x for x in var.named_children if x.type in ('user_type', 'nullable_type')), None)
        value = [x for x in c.named_children if x.type not in ('modifiers', 'variable_declaration')]
        ktype = self.simple_type(declared) if declared is not None else None
        jt = self.b.jtype(declared) if declared is not None else None
        init = value[0] if value else None
        if init is not None and ktype is None:
            ktype = self.constructed(init)
            if ktype: jt = ktype
        jname = name
        if self.local(name) and self.in_lambda:
            jname = self.fresh(name); self.renames[-1][name] = jname
        if init is None:
            self.declare(name, ktype)
            return self.emit(row, f'{jt or "Object"} {jname} = null;')
        if init.type in ('if_expression', 'when_expression', 'try_expression') and not self.simple_branches(init):
            self.emit(row, f'{jt or "Object"} {jname} = null;')
            self.declare(name, ktype)
            return self.value_into(init, jname)
        text = self.ex(init)
        self.declare(name, ktype)
        self.emit(row, f'{jt or "var"} {jname} = {text};')

    def simple_type(self, node):
        if node is None: return None
        if node.type == 'nullable_type': return self.simple_type(node.named_children[0] if node.named_children else None)
        ids = [c for c in node.named_children if c.type == 'identifier']
        return _t(ids[-1], self.s) if ids else None

    def constructed(self, init):
        """The class an initializer constructs (`User(..)`, `x.copy(..)` of a known local)."""
        if init.type == 'call_expression':
            callee = init.named_children[0]
            if callee.type == 'identifier' and _t(callee, self.s)[:1].isupper():
                return _t(callee, self.s)
            if callee.type == 'navigation_expression' and _t(callee.named_children[-1], self.s) == 'copy':
                recv = callee.named_children[0]
                if recv.type == 'identifier': return self.local_type(_t(recv, self.s))
        if init.type == 'identifier': return self.local_type(_t(init, self.s))
        return None

    def assignment(self, c):
        s = self.s
        left, right = c.named_children[0], c.named_children[-1]
        op = next((x for x in _tokens(c) if x.endswith('=')), '=')
        value = self.ex(right)
        if left.type == 'identifier':
            name = _t(left, s)
            if not self.local(name):
                target = self.implicit_member(name)
                if target is not None:
                    if op != '=': raise Untranslated('kotlin_compound_assignment_untranslated')
                    return f'{target}.{setter(name)}({value})'
            return f'{self.rename(name)} {op} {value}'
        if left.type == 'navigation_expression' and op == '=':
            parts = left.named_children
            return f'{self.ex(parts[0])}.{setter(_t(parts[-1], s))}({value})'
        if left.type == 'index_expression' and op == '=':
            parts = left.named_children
            if len(parts) != 2: raise Untranslated()
            # Spring's Kotlin extension Model.set / ModelMap.set is addAttribute; otherwise a map's put
            model = parts[0].type == 'identifier' and self.local_type(_t(parts[0], s)) in ('Model', 'ModelMap')
            return f'{self.ex(parts[0])}.{"addAttribute" if model else "put"}({self.ex(parts[1])}, {value})'
        raise Untranslated('kotlin_compound_assignment_untranslated')

    def implicit_member(self, name):
        """A bare name not declared locally inside apply/run/with or an extension function: the receiver's member
        when the receiver's class is known to have it; None when it is not a receiver member (the enclosing class)."""
        for expr_, ktype in reversed(self.this_bindings):
            members = self.members_of(ktype) if ktype else None
            if members is None: raise Untranslated('kotlin_scope_receiver_unknown')
            if name in members: return expr_
        if self.receiver is not None:
            jname, ktype = self.receiver
            members = self.members_of(ktype)
            if members is None or name in members: return jname
        return None

    def for_loop(self, c):
        s, row = self.s, c.start_point[0]
        kids = c.named_children
        var = next((k for k in kids if k.type == 'variable_declaration'), None)
        if var is None: raise Untranslated('kotlin_destructuring_untranslated')
        name = _t(next((x for x in var.named_children if x.type == 'identifier'), None), s)
        body = next((k for k in kids if k.type in ('block', 'control_structure_body')), None)
        iterable = next((k for k in kids if k is not var and k is not body), None)
        self.push()
        self.declare(name, None)
        if iterable is not None and iterable.type == 'range_expression':
            lo, hi = iterable.named_children
            self.emit(row, f'for (int {name} = {self.ex(lo)}; {name} <= {self.ex(hi)}; {name}++) {{')
        elif iterable is not None and iterable.type == 'infix_expression' and _t(iterable.named_children[1], s) == 'until':
            lo, _, hi = iterable.named_children
            self.emit(row, f'for (int {name} = {self.ex(lo)}; {name} < {self.ex(hi)}; {name}++) {{')
        else:
            self.emit(row, f'for (var {name} : {self.ex(iterable)}) {{')
        self.block(body)
        self.pop()
        self.emit(c.end_point[0], '}')

    # ---------- if / when / try ----------
    def simple_branches(self, node):
        """Every branch is one expression without its own statements: usable as a Java ternary."""
        if node.type == 'if_expression':
            branches = node.named_children[1:]
            if len(branches) != 2: return False
        elif node.type == 'when_expression':
            entries = [e for e in node.named_children if e.type == 'when_entry']
            if not entries or 'else' not in _tokens(entries[-1]): return False
            branches = [e.named_children[-1] for e in entries]
        else:
            return False
        for b in branches:
            items = _body_items(b)
            if len(items) != 1 or items[0].type in ('if_expression', 'when_expression', 'try_expression', 'jump_expression',
                                                     'return_expression', 'assignment', 'property_declaration'):
                return False
            if items[0].type == 'call_expression' and self.scope_call(items[0]) is not None: return False
        return True

    def value_into(self, node, value):
        tp = node.type
        if tp == 'if_expression': return self.if_statement(node, value)
        if tp == 'when_expression': return self.when_statement(node, value)
        if tp == 'try_expression': return self.try_statement(node, value)
        if tp == 'parenthesized_expression' and node.named_children:
            return self.value_into(node.named_children[0], value)
        if tp == 'call_expression' and self.scope_call(node) is not None:
            return self.scope_statement(node, value)
        if tp in ('jump_expression', 'return_expression', 'throw_expression'):
            return self._statement(node, None)
        text = self.ex(node)
        self.emit(node.start_point[0], ('return ' if value == 'return' else f'{value} = ') + text + ';')

    def branch(self, node, value, open_row, close_row):
        self.emit(open_row, '{')
        self.push()
        self.block(node, value)
        self.pop()
        self.emit(close_row, '}')

    def if_statement(self, c, value):
        kids = c.named_children
        cond, branches = kids[0], kids[1:]
        self.emit(c.start_point[0], 'if (' + self.ex(cond) + ')')
        if not branches: raise Untranslated()
        self.branch(branches[0], value, branches[0].start_point[0], branches[0].end_point[0])
        if len(branches) > 1:
            self.emit(branches[1].start_point[0], 'else')
            self.branch(branches[1], value, branches[1].start_point[0], branches[1].end_point[0])
        elif value not in (None, 'return'):
            self.emit(c.end_point[0], f'else {{ {value} = null; }}')

    def when_statement(self, c, value):
        s = self.s
        subject_node = next((k for k in c.named_children if k.type == 'when_subject'), None)
        subject = None
        if subject_node is not None:
            inner = subject_node.named_children
            if inner and inner[0].type == 'variable_declaration' or len(inner) != 1:
                raise Untranslated('kotlin_when_subject_untranslated')
            subject = self.fresh('when')
            self.emit(c.start_point[0], f'var {subject} = {self.ex(inner[0])};')
        entries = [e for e in c.named_children if e.type == 'when_entry']
        first_ = True
        has_else = False
        for e in entries:
            body = e.named_children[-1] if e.named_children else None
            conds = e.named_children[:-1]
            row = e.start_point[0]
            if 'else' in _tokens(e):
                has_else = True
                self.emit(row, 'else' if not first_ else 'if (true)')
            else:
                rendered = [self.when_condition(x, subject) for x in conds]
                self.emit(row, ('' if first_ else 'else ') + 'if (' + ' || '.join(rendered or ['true']) + ')')
            self.branch(body, value, row, e.end_point[0])
            first_ = False
        if first_:
            return
        if not has_else and value not in (None, 'return'):
            self.emit(c.end_point[0], f'else {{ {value} = null; }}')

    def when_condition(self, x, subject):
        s = self.s
        if x.type == 'type_test':
            if subject is None: raise Untranslated('kotlin_when_condition_untranslated')
            negate = '!' in _t(x, s).split('is')[0]
            return ('!' if negate else '') + f'({subject} instanceof {self.b.jtype(x.named_children[-1])})'
        if x.type == 'range_test':
            if subject is None: raise Untranslated('kotlin_when_condition_untranslated')
            negate = _t(x, s).lstrip().startswith('!')
            return ('!' if negate else '') + f'{self.ex(x.named_children[-1])}.contains({subject})'
        if subject is None:
            return self.ex(x)
        return f'{subject}.equals({self.ex(x)})'

    def try_statement(self, c, value):
        s = self.s
        kids = c.named_children
        body = kids[0]
        self.emit(c.start_point[0], 'try')
        self.branch(body, value, body.start_point[0], body.end_point[0])
        for k in kids[1:]:
            if k.type == 'catch_block':
                ident = next((x for x in k.named_children if x.type == 'identifier'), None)
                etype = next((x for x in k.named_children if x.type in ('user_type', 'nullable_type')), None)
                block = next((x for x in k.named_children if x.type == 'block'), None)
                name = _t(ident, s) or 'e'
                self.emit(k.start_point[0], f'catch ({self.b.jtype(etype)} {name})')
                self.push(); self.declare(name, None)
                self.branch(block, value, k.start_point[0], k.end_point[0])
                self.pop()
            elif k.type == 'finally_block':
                block = next((x for x in k.named_children if x.type == 'block'), None)
                self.emit(k.start_point[0], 'finally')
                self.branch(block, None, k.start_point[0], k.end_point[0])

    # ---------- scope functions ----------
    def scope_call(self, c):
        """(name, receiver node or None, lambda node) for let/also/apply/run/takeIf/with with a trailing lambda."""
        kids = c.named_children
        if not kids: return None
        lam = next((k for k in kids if k.type == 'annotated_lambda'), None)
        args = next((k for k in kids if k.type == 'value_arguments'), None)
        callee = kids[0]
        if lam is None: return None
        lam = next((k for k in lam.named_children if k.type == 'lambda_literal'), None)
        if lam is None: return None
        if callee.type == 'navigation_expression' and len(callee.named_children) == 2:
            name = _t(callee.named_children[-1], self.s)
            if name in SCOPE and (args is None or not args.named_children):
                return name, callee.named_children[0], lam
        if callee.type == 'identifier' and _t(callee, self.s) == 'run' and (args is None or not args.named_children):
            return 'run', None, lam
        if callee.type == 'call_expression' and _t(callee.named_children[0], self.s) == 'with':
            wargs = [a for a in (next((k for k in callee.named_children if k.type == 'value_arguments'), None) or callee).named_children
                     if a.type == 'value_argument']
            if len(wargs) == 1:
                return 'with', wargs[0].named_children[-1], lam
        return None

    def scope_statement(self, c, value):
        """Inline `x.let { .. }` & co.: bind the receiver to a local (or `this` for apply/run/with), run the lambda's
        statements in place, and use its last value (let/run/with) or the receiver (also/apply/takeIf) as the result."""
        name, recv, lam = self.scope_call(c)
        row = c.start_point[0]
        params = next((k for k in lam.named_children if k.type == 'lambda_parameters'), None)
        pnames = [_t(next((x for x in v.named_children if x.type == 'identifier'), None), self.s)
                  for v in (params.named_children if params else []) if v.type == 'variable_declaration']
        if params is not None and len(pnames) != len([v for v in params.named_children]):
            raise Untranslated('kotlin_destructuring_untranslated')
        holder = self.fresh('scope')
        rtype = None
        if recv is not None:
            rtype = self.constructed(recv) if recv.type in ('call_expression', 'identifier') else None
            self.emit(row, f'var {holder} = {self.ex(recv)};')
        elif name == 'run':
            holder = 'this'
        self.emit(row, '{')
        self.push()
        uses_this = name in ('apply', 'run', 'with')
        if uses_this and recv is not None:
            self.this_bindings.append((holder, rtype))
        elif not uses_this:
            pname = pnames[0] if pnames else 'it'
            self.renames[-1][pname] = holder
            self.declare(pname, rtype)
        carries = name in ('let', 'run', 'with')
        result = self.fresh('value') if value is not None and carries else None
        if result: self.out.insert(self._block_start(), (row, f'Object {result} = null;'))
        try:
            self.block(lam, result)
        finally:
            if uses_this and recv is not None: self.this_bindings.pop()
            self.pop()
        self.emit(lam.end_point[0], '}')
        if value is not None:
            self.emit(lam.end_point[0], ('return ' if value == 'return' else f'{value} = ') + (result or holder) + ';')

    def _block_start(self):
        """Index of the `{` just opened (the result variable is declared before it, in the enclosing scope)."""
        return max(i for i, (_, x) in enumerate(self.out) if x == '{')

    # ---------- expressions ----------
    def ex(self, node):
        s = self.s
        if node is None: raise Untranslated()
        tp = node.type
        if tp == 'identifier':
            return self.ex_name(_t(node, s))
        if tp in ('this_expression',):
            if '@' in _t(node, s): raise Untranslated('kotlin_label_untranslated')
            if self.this_bindings: return self.this_bindings[-1][0]
            if self.receiver is not None: return self.receiver[0]
            return 'this'
        if tp == 'super_expression':
            return 'super'
        if tp == 'string_literal':
            return self.template(node)
        if tp in ('number_literal', 'integer_literal', 'long_literal', 'real_literal', 'hex_literal', 'bin_literal',
                  'unsigned_literal', 'float_literal'):
            return re.sub(r'[uU]L?$', '', _t(node, s))
        if tp in ('character_literal', 'boolean_literal', 'null_literal') or _t(node, s) in ('true', 'false', 'null'):
            return _t(node, s)
        if tp == 'parenthesized_expression':
            return '(' + self.ex(node.named_children[0]) + ')'
        if tp == 'navigation_expression':
            parts = node.named_children
            if '::' in _tokens(node):
                return self.callable_reference(node)
            if len(parts) != 2: raise Untranslated()
            name = _t(parts[1], s)
            if name == 'class': return self.ex(parts[0]) + '.class'
            if name == 'java' and parts[0].type in ('callable_reference', 'navigation_expression') and '::' in _t(parts[0], s):
                return self.ex(parts[0])
            return self.ex(parts[0]) + '.' + name
        if tp == 'callable_reference':
            return self.callable_reference(node)
        if tp == 'call_expression':
            return self.call(node)
        if tp == 'unary_expression' or tp == 'prefix_expression' or tp == 'postfix_expression':
            inner = node.named_children
            text = _t(node, s)
            if not inner: raise Untranslated()
            if text.endswith('!!'): return self.ex(inner[0])
            for op in ('++', '--'):
                if text.startswith(op): return op + self.ex(inner[0])
                if text.endswith(op): return self.ex(inner[0]) + op
            op = text[:text.index(_t(inner[0], s))].strip() if _t(inner[0], s) in text else ''
            if op in ('!', '-', '+'): return op + self.ex(inner[0])
            raise Untranslated()
        if tp == 'binary_expression':
            left, right = node.named_children[0], node.named_children[-1]
            op = next((x for x in _tokens(node)), None)
            if op == '?:':
                if right.type in ('jump_expression', 'return_expression', 'throw_expression'):
                    return self.elvis_jump(node, left, right)
                held = self.fresh('elvis')
                self.emit(node.start_point[0], f'var {held} = {self.ex(left)};')
                return f'({held} != null ? {held} : {self.ex(right)})'
            if op is None: raise Untranslated()
            return f'{self.ex(left)} {OPS.get(op, op)} {self.ex(right)}'
        if tp == 'as_expression':
            target = node.named_children[-1]
            return f'(({self.b.jtype(target)}) {self.ex(node.named_children[0])})'
        if tp == 'is_expression':
            negate = '!is' in _t(node, s)
            return ('!' if negate else '') + f'({self.ex(node.named_children[0])} instanceof {self.b.jtype(node.named_children[-1])})'
        if tp == 'in_expression':
            negate = '!in' in _t(node, s)
            return ('!' if negate else '') + f'{self.ex(node.named_children[-1])}.contains({self.ex(node.named_children[0])})'
        if tp == 'infix_expression':
            left, fn, right = node.named_children
            name = _t(fn, s)
            if name in ('to', 'until', 'downTo', 'step'): raise Untranslated('kotlin_infix_untranslated')
            if name in ('and', 'or', 'xor', 'shl', 'shr', 'ushr'):
                return f'{self.ex(left)} {dict(and_="&", or_="|", xor="^", shl="<<", shr=">>", ushr=">>>")[name + "_" if name in ("and", "or") else name]} {self.ex(right)}'
            return f'{self.ex(left)}.{name}({self.ex(right)})'
        if tp in ('if_expression', 'when_expression', 'try_expression'):
            if tp != 'try_expression' and self.simple_branches(node):
                return self.ternary(node)
            held = self.fresh('value')
            self.emit(node.start_point[0], f'Object {held} = null;')
            self.value_into(node, held)
            return held
        if tp == 'lambda_literal':
            return self.lambda_(node)
        if tp == 'annotated_lambda':
            lam = next((k for k in node.named_children if k.type == 'lambda_literal'), None)
            return self.lambda_(lam)
        if tp == 'index_expression':
            parts = node.named_children
            if len(parts) != 2: raise Untranslated()
            return f'{self.ex(parts[0])}.get({self.ex(parts[1])})'
        if tp in ('jump_expression', 'return_expression', 'throw_expression'):
            raise Untranslated('kotlin_jump_in_expression_untranslated')
        if tp == 'range_expression':
            raise Untranslated('kotlin_range_untranslated')
        if tp in ('object_literal', 'anonymous_function', 'collection_literal'):
            raise Untranslated('kotlin_expression_untranslated')
        raise Untranslated('kotlin_expression_untranslated')

    def ternary(self, node):
        if node.type == 'if_expression':
            cond, a, b = node.named_children
            return f'({self.ex(cond)} ? {self.ex(_body_items(a)[0])} : {self.ex(_body_items(b)[0])})'
        subject_node = next((k for k in node.named_children if k.type == 'when_subject'), None)
        subject = None
        if subject_node is not None:
            inner = subject_node.named_children
            if len(inner) != 1 or inner[0].type == 'variable_declaration':
                raise Untranslated('kotlin_when_subject_untranslated')
            subject = self.fresh('when')
            self.emit(node.start_point[0], f'var {subject} = {self.ex(inner[0])};')
        entries = [e for e in node.named_children if e.type == 'when_entry']
        out = self.ex(_body_items(entries[-1].named_children[-1])[0])
        for e in reversed(entries[:-1]):
            conds = ' || '.join(self.when_condition(x, subject) for x in e.named_children[:-1]) or 'true'
            out = f'({conds} ? {self.ex(_body_items(e.named_children[-1])[0])} : {out})'
        return out

    def elvis_jump(self, node, left, right):
        """`a ?: return x` / `a ?: throw E()`: the value, or the jump when it is null."""
        if self.in_lambda and right.type == 'return_expression':
            raise Untranslated('kotlin_label_untranslated')
        held = self.fresh('elvis')
        row = node.start_point[0]
        self.emit(row, f'var {held} = {self.ex(left)};')
        self.emit(right.start_point[0], f'if ({held} == null) {{')
        self._statement(right, None)
        self.emit(right.end_point[0], '}')
        return held

    def callable_reference(self, node):
        text = _t(node, self.s)
        if '::class' in text:
            return re.sub(r'::class(\.java)?', '.class', text)
        left, _, right = text.partition('::')
        left = left.strip()
        if left and left in ('this',):
            left = self.ex(node.named_children[0])
        elif left and self.local(left):
            left = self.rename(left)
        elif not left:
            top = self.sig.get('functions', {}).get(right.strip())
            if not top: raise Untranslated('kotlin_function_reference_untranslated')
            left = self.holder(top[0])
        return left + '::' + right.strip()

    def template(self, node):
        """String template -> concatenation, each interpolated value translated strictly ("a=$x" -> "a=" + x)."""
        return self.b.template(node, expr=self.ex,
                               ident=lambda name: self.ex_name(name))

    def ex_name(self, name):
        if self.local(name) or any(name in r for r in self.renames): return self.rename(name)
        member = self.implicit_member(name)
        return f'{member}.{name}' if member is not None else name

    def lambda_(self, lam):
        """A lambda passed on (forEach, map, ..): a Java lambda whose last expression is its return value."""
        if lam is None: raise Untranslated()
        s = self.s
        params = next((k for k in lam.named_children if k.type == 'lambda_parameters'), None)
        names = []
        for v in (params.named_children if params else []):
            if v.type != 'variable_declaration': raise Untranslated('kotlin_destructuring_untranslated')
            names.append(_t(next((x for x in v.named_children if x.type == 'identifier'), None), s))
        if params is None and re.search(r'\bit\b', _t(lam, s)):
            names = ['it']
        saved = self.out
        self.out = []
        self.push()
        for n in names:
            self.declare(n, None)
        self.in_lambda += 1
        try:
            self.block(lam, 'return')
        finally:
            self.in_lambda -= 1
            self.pop()
            inner, self.out = self.out, saved
        start = lam.start_point[0]
        body, row = '', start
        for r, text in inner:
            if r > row: body += '\n' * (r - row); row = r
            body += ' ' + text
        head = names[0] if len(names) == 1 else '(' + ', '.join(names) + ')'
        return f'{head} -> {{{body} }}'

    # ---------- calls ----------
    def call(self, node):
        s = self.s
        kids = node.named_children
        callee = kids[0]
        args_node = next((k for k in kids if k.type == 'value_arguments'), None)
        lam = next((k for k in kids if k.type == 'annotated_lambda'), None)
        args = [a for a in (args_node.named_children if args_node else []) if a.type == 'value_argument']
        if self.scope_call(node) is not None:
            held = self.fresh('value')
            self.emit(node.start_point[0], f'Object {held} = null;')
            self.scope_statement(node, held)
            return held
        if callee.type == 'identifier':
            name = _t(callee, s)
            if name in COROUTINES: raise Untranslated('kotlin_coroutine_untranslated')
            if name in BUILDERS and lam is not None: raise Untranslated('kotlin_builder_untranslated')
            if self.local(name):
                return self.rename(name) + '.invoke(' + ', '.join(self.args(args, lam, None)) + ')'
            if name in COLLECTIONS:
                rendered = ', '.join(self.args(args, lam, None))
                j = COLLECTIONS[name]
                return f'{j}({rendered})' + (')' if j.startswith('new ') else '')
            if name in MAPS:
                pairs = []
                for a in args:
                    v = a.named_children[-1]
                    if v.type != 'infix_expression' or _t(v.named_children[1], s) != 'to':
                        raise Untranslated('kotlin_map_literal_untranslated')
                    pairs += [self.ex(v.named_children[0]), self.ex(v.named_children[2])]
                j = MAPS[name]
                return f'{j}({", ".join(pairs)})' + (')' if j.startswith('new ') else '')
            if name in ('println', 'print'):
                return f'System.out.{name}(' + ', '.join(self.args(args, lam, None)) + ')'
            if name in ('requireNotNull', 'checkNotNull') and args:
                return self.ex(args[0].named_children[-1])
            if name in ('require', 'check', 'assert') and args:
                return f'java.util.Objects.requireNonNull({self.ex(args[0].named_children[-1])})'
            if name in ('error', 'TODO'):
                return f'new IllegalStateException(' + ', '.join(self.args(args, None, None)) + ')'
            if name[:1].isupper():
                return f'new {name}(' + ', '.join(self.args(args, lam, self.sig.get('constructors', {}).get(name))) + ')'
            top = self.sig.get('functions', {}).get(name)
            if top and not self.receiver_has(name):
                f = top[0] if len(top) == 1 else None
                if f is None: raise Untranslated('kotlin_overload_untranslated')
                if f['receiver']:
                    target = self.implicit_receiver()
                    if target is None: raise Untranslated('kotlin_extension_receiver_untranslated')
                    return f"{self.holder(f)}.{name}(" + ', '.join([target] + self.args(args, lam, [f['params']])) + ')'
                return f"{self.holder(f)}.{name}(" + ', '.join(self.args(args, lam, [f['params']])) + ')'
            member = self.implicit_member(name) if (self.this_bindings or self.receiver) else None
            prefix = f'{member}.' if member is not None else ''
            return prefix + name + '(' + ', '.join(self.args(args, lam, self.sig.get('methods', {}).get(name))) + ')'
        if callee.type == 'navigation_expression' and len(callee.named_children) == 2 and '::' not in _tokens(callee):
            recv_node, name_node = callee.named_children
            name = _t(name_node, s)
            if name in COROUTINES or name in ('await', 'collect', 'emit'):
                raise Untranslated('kotlin_coroutine_untranslated')
            if name == 'copy':
                return self.copy(recv_node, args, node)
            if name in ('forEachIndexed', 'mapIndexed', 'associate', 'associateBy', 'groupBy', 'fold', 'reduce'):
                raise Untranslated('kotlin_collection_call_untranslated')
            recv = self.ex(recv_node)
            ext = self.sig.get('extensions', {}).get(name)
            if ext and name not in self.sig.get('methods', {}):
                if len(ext) != 1: raise Untranslated('kotlin_overload_untranslated')
                f = ext[0]
                return f"{self.holder(f)}.{name}(" + ', '.join([recv] + self.args(args, lam, [f['params']])) + ')'
            if recv_node.type == 'identifier' and _t(recv_node, s)[:1].isupper() and not self.local(_t(recv_node, s)):
                sigs = None
            else:
                sigs = self.sig.get('methods', {}).get(name)
            return f'{recv}.{name}(' + ', '.join(self.args(args, lam, sigs)) + ')'
        if callee.type == 'call_expression' or callee.type == 'parenthesized_expression':
            return self.ex(callee) + '.invoke(' + ', '.join(self.args(args, lam, None)) + ')'
        raise Untranslated('kotlin_call_untranslated')

    def holder(self, f):
        return f['holder'] if f['package'] == self.package else f"{f['package']}.{f['holder']}"

    def receiver_has(self, name):
        for _, ktype in self.this_bindings:
            m = self.members_of(ktype) if ktype else None
            if m and name in m: return True
        return False

    def implicit_receiver(self):
        if self.this_bindings: return self.this_bindings[-1][0]
        if self.receiver is not None: return self.receiver[0]
        return None

    def args(self, args, lam, signatures):
        """Arguments in Java order. Named ones are placed by the callee's declared parameter names (`signatures`: the
        parameter name lists of every declaration with that name in the scan); skipped defaults become null.
        Unknown callee with named arguments: written order kept, marked uncertain."""
        s = self.s
        named, positional = {}, []
        for a in args:
            kids = a.named_children
            if not kids: continue
            if '*' in _tokens(a): raise Untranslated('kotlin_spread_untranslated')
            if len(kids) == 2 and kids[0].type == 'identifier' and '=' in _tokens(a):
                named[_t(kids[0], s)] = kids[1]
            else:
                if named: raise Untranslated('kotlin_named_arguments_uncertain')
                positional.append(kids[-1])
        trailing = self.lambda_(next((k for k in lam.named_children if k.type == 'lambda_literal'), None)) if lam is not None else None
        if not named:
            out = [self.ex(x) for x in positional]
            return out + ([trailing] if trailing is not None else [])
        fits = []
        for params in signatures or []:
            names = [p['name'] for p in params]
            if all(n in names for n in named) and len(positional) <= len(names):
                fits.append(params)
        if len({tuple(p['name'] for p in f) for f in fits}) != 1:
            # callee unknown or ambiguous: keep the written order and say the mapping is not certain
            self.mark(next(iter(named.values())).start_point[0], 'kotlin_named_arguments_uncertain')
            out = [self.ex(x) for x in positional] + [self.ex(v) for v in named.values()]
            return out + ([trailing] if trailing is not None else [])
        params = fits[0]
        out = []
        for i, p in enumerate(params):
            if i < len(positional): out.append(self.ex(positional[i]))
            elif p['name'] in named: out.append(self.ex(named[p['name']]))
            elif trailing is not None and i == len(params) - 1: out.append(trailing); trailing = None
            elif p['default']: out.append('null')
            else: raise Untranslated('kotlin_named_arguments_uncertain')
        return out + ([trailing] if trailing is not None else [])

    def copy(self, recv_node, args, node):
        """`x.copy(email = e)`: a new object with x's members, `email` replaced: a copy of x with the member set."""
        s = self.s
        held = self.fresh('copy')
        row = node.start_point[0]
        self.emit(row, f'var {held} = {self.ex(recv_node)};')
        for a in args:
            kids = a.named_children
            if not (len(kids) == 2 and kids[0].type == 'identifier' and '=' in _tokens(a)):
                raise Untranslated('kotlin_copy_untranslated')
            name = _t(kids[0], s)
            self.emit(row, f'{held}.{setter(name)}({self.ex(kids[1])});')
        return held
