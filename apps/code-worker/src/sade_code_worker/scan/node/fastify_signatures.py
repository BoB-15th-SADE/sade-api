"""Evidence for a request signature check whose failure rejects a Fastify request."""

from .engine.node_eval import Const, Ctx, ExtV, FuncV
from .engine.node_index import FUNCTION_TYPES, param_patterns, text
from .fastify_media import _const
from .flow_adapters import _returns

REQUEST, MAC = 1, 2
MAX_DEPTH = 20


class SignatureChecks:
    def __init__(self, reader):
        self.reader = reader
        self.ev = reader.ev
        self.tracer = None

    def field(self, member, ctx):
        if member.type == "subscript_expression":
            value = self.reader._value(member.child_by_field_name("index"), ctx)
            return value.value if isinstance(value, Const) and isinstance(value.value, str) else None
        return self.ev.member_name(member, ctx.file.src)

    def initializer(self, node, ctx):
        if node is None or node.type not in {"identifier", "shorthand_property_identifier"}:
            return None
        if binding := _const(self.reader.a.ix, ctx.file, node):
            return binding.child_by_field_name("value")
        # Immutable destructured parts retain the input's provenance.
        name = text(node, ctx.file.src)
        binding = self.reader.a.ix.lookup(ctx.file, node, name)
        if binding is not None and binding.kind == "var" and binding.path and binding.node.end_byte <= node.start_byte:
            declaration = binding.node.parent
            if declaration.type == "lexical_declaration" and declaration.children[0].type == "const":
                return binding.node.child_by_field_name("value")
        return None

    def request_parts(self, node, ctx, request, depth=0):
        node = self.reader._strip(node)
        if node is None or depth >= MAX_DEPTH:
            return set()
        if value := self.initializer(node, ctx):
            return self.request_parts(value, ctx, request, depth + 1)
        if node.type in {"member_expression", "subscript_expression"}:
            base = node.child_by_field_name("object")
            field = self.field(node, ctx)
            if text(base, ctx.file.src) == request and field in {"headers", "body"}:
                return {field}
            if base is not None and base.type == "member_expression" and field:
                req = text(base.child_by_field_name("object"), ctx.file.src)
                area = self.field(base, ctx)
                if req == request and (area == "query" and field.lower() in {"sig", "signature"}
                                       or area == "headers" and field.lower().endswith("-signature")):
                    return {"signature"}
            return set()
        if node.type == "ternary_expression":
            return set.union(*(self.request_parts(node.child_by_field_name(part), ctx, request, depth + 1)
                               for part in ("consequence", "alternative")))
        return set()

    def crypto(self, node, ctx):
        value = self.reader._value(node, ctx)
        if isinstance(value, ExtV) and value.module in {"node:crypto", "crypto"} and len(value.path) == 1:
            return value.path[0]
        return None

    def inputs(self, function, ctx, flags, arguments):
        bound = dict(flags) if function.file.rel == ctx.file.rel else {}
        for index, pattern, *_ in param_patterns(function.node):
            if pattern is not None and pattern.type == "identifier":
                bound[text(pattern, function.file.src)] = arguments[index] if index < len(arguments) else 0
        return Ctx(function.file, function.env or {}, function.this), bound

    def flags(self, node, ctx, flags, depth):
        node = self.reader._strip(node)
        if node is None or depth >= MAX_DEPTH:
            return 0
        if node.type == "identifier":
            name = text(node, ctx.file.src)
            if name in flags:
                return flags[name]
        if value := self.initializer(node, ctx):
            return self.flags(value, ctx, flags, depth + 1)
        if node.type in {"member_expression", "subscript_expression"}:
            return self.flags(node.child_by_field_name("object"), ctx, flags, depth + 1)
        if node.type == "ternary_expression":
            left, right = (self.flags(node.child_by_field_name(part), ctx, flags, depth + 1)
                           for part in ("consequence", "alternative"))
            return left & right
        if node.type != "call_expression":
            return 0
        fn = node.child_by_field_name("function")
        if self.crypto(fn, ctx) == "createHmac":
            return MAC
        args = self.ev.args_of(node)
        if fn is not None and fn.type == "member_expression":
            base = fn.child_by_field_name("object")
            field = self.field(fn, ctx)
            if field in {"update", "digest", "toString", "split", "slice", "subarray", "trim"}:
                return self.flags(base, ctx, flags, depth + 1)
            if field == "from" and text(base, ctx.file.src) == "Buffer" and args:
                return self.flags(args[0], ctx, flags, depth + 1)
        target = self.reader._value(fn, ctx)
        if isinstance(target, FuncV) and target.node is not None:
            child, bound = self.inputs(target, ctx, flags, [self.flags(a, ctx, flags, depth + 1) for a in args])
            result = {self.flags(ret, child, bound, depth + 1) for ret in _returns(target.node)}
            if len(result) == 1:
                return next(iter(result))
        return 0

    def verifies(self, node, ctx, flags, depth):
        node = self.reader._strip(node)
        if node is None or depth >= MAX_DEPTH:
            return False
        if value := self.initializer(node, ctx):
            return self.verifies(value, ctx, flags, depth + 1)
        if node.type == "binary_expression":
            op = text(node.child_by_field_name("operator"), ctx.file.src)
            if op in {"&&", "||"}:
                proofs = (self.verifies(node.child_by_field_name(side), ctx, flags, depth + 1)
                          for side in ("left", "right"))
                return any(proofs) if op == "&&" else all(proofs)
        if node.type != "call_expression":
            return False
        fn = node.child_by_field_name("function")
        args = self.ev.args_of(node)
        if self.crypto(fn, ctx) == "timingSafeEqual" and len(args) == 2:
            return {self.flags(arg, ctx, flags, depth + 1) for arg in args} == {REQUEST, MAC}
        if fn is not None and fn.type == "member_expression" and self.field(fn, ctx) == "some" and len(args) == 1:
            callback = self.reader._value(args[0], ctx)
            base = self.flags(fn.child_by_field_name("object"), ctx, flags, depth + 1)
            return isinstance(callback, FuncV) and self.function_verifies(callback, ctx, flags, [base], depth + 1)
        target = self.reader._value(fn, ctx)
        values = [self.flags(arg, ctx, flags, depth + 1) for arg in args]
        return isinstance(target, FuncV) and self.function_verifies(target, ctx, flags, values, depth + 1)

    def function_verifies(self, target, ctx, flags, values, depth):
        if target.node is None or depth >= MAX_DEPTH:
            return False
        child, bound = self.inputs(target, ctx, flags, values)
        results = [self.verifies(ret, child, bound, depth + 1) for ret in _returns(target.node)
                   if self.reader._strip(ret).type != "false"]
        return bool(results) and all(results)

    def signature_call(self, node, ctx, req):
        if node is None or node.type != "call_expression":
            return False
        args = self.ev.args_of(node)
        carriers = [self.request_parts(arg, ctx, req) for arg in args]
        all_parts = set().union(*carriers)
        if "signature" not in all_parts and not {"body", "headers"} <= all_parts:
            return False
        flags = [REQUEST if part & {"signature", "headers"} else 0 for part in carriers]
        fn = node.child_by_field_name("function")
        target = self.reader._value(fn, ctx)
        if isinstance(target, FuncV):
            return self.function_verifies(target, ctx, {}, flags, 0)
        if fn is None or fn.type != "member_expression":
            return False
        if self.tracer is None:
            from .flows import FlowTracer

            self.tracer = FlowTracer(self.reader.a)
        candidates = self.tracer.injected.candidates(fn, ctx)
        return bool(candidates) and all(self.function_verifies(target, ctx, {}, flags, 0) for target, _ in candidates)

    def failure(self, predicate, ctx, request, depth=0):
        predicate = self.reader._strip(predicate)
        if predicate is None or depth >= MAX_DEPTH:
            return False
        operator = text(predicate.child_by_field_name("operator"), ctx.file.src)
        if predicate.type == "binary_expression" and operator == "||":
            return any(self.failure(predicate.child_by_field_name(side), ctx, request, depth + 1)
                       for side in ("left", "right"))
        if predicate.type == "unary_expression" and operator == "!":
            verifier = self.reader._strip(predicate.child_by_field_name("argument"))
            return self.signature_call(self.initializer(verifier, ctx) or verifier, ctx, request)
        return False

    def rejected_guard(self, function, ctx, request, reject):
        body = function.node.child_by_field_name("body")
        if not request or body is None or body.type != "statement_block":
            return None
        for node in body.named_children:
            if node.type in {"comment", "lexical_declaration", "variable_declaration", "function_declaration"}:
                continue
            if node.type != "if_statement":
                return None
            predicate = node.child_by_field_name("condition")
            failure = node.child_by_field_name("consequence")
            if failure is None or not self.failure(predicate, ctx, request):
                return None
            statements = failure.named_children if failure.type == "statement_block" else (failure,)
            for statement in statements:
                if statement.type in {"return_statement", "throw_statement"}:
                    status = reject(statement)
                    if status is not None:
                        return predicate, statement, status
                    return None
                if statement.type == "expression_statement" and text(statement, ctx.file.src).startswith(request + ".log."):
                    continue
                if statement.type not in {"comment", *FUNCTION_TYPES}:
                    return None
            return None
        return None
