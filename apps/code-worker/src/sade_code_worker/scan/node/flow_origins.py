"""Identify code reached outside request handlers from the package startup script or a registered timer."""
import posixpath
import re

from .engine.node_eval import Ctx, FuncV, ObjV
from .engine.node_index import FUNCTION_TYPES, line_of, text


def _passes_callback(arg):
    if arg.type != "object":
        return arg.type in FUNCTION_TYPES
    for item in arg.named_children:
        value = item.child_by_field_name("value") if item.type == "pair" else item
        if value is not None and value.type in FUNCTION_TYPES:
            return True
    return False


def background_origins(tracer):
    queue, origins, visited = [], {}, set()
    for directory, manifest in tracer.ix.packages.items():
        scripts = manifest.get("scripts")
        script = scripts.get("start") if isinstance(scripts, dict) else None
        if not isinstance(script, str):
            continue
        # Only ordinary node/tsx/ts-node program invocations. Ignore shell expressions and unrelated scripts.
        match = re.search(r"(?:^|&&\s*)(?:node|tsx|ts-node)\s+(?:--[\w=-]+(?:\.[\w.-]+)?\s+)*([\w./-]+\.[cm]?[jt]s)(?:\s|$)", script)
        if match:
            path = posixpath.normpath(posixpath.join(directory, match[1]))
            file = tracer.ix.files.get(path)
            if file:
                queue.append((file, file.root, "startup", {"file": path, "line": 1}, Ctx(file, {}), ()))
    while queue:
        file, body, kind, source, ctx, signature = queue.pop()
        key = (file.rel, body.start_byte, kind, signature)
        if key in visited:
            continue
        visited.add(key)
        tracer.ev.begin_unit()
        from .flows import _decided_calls
        for call in _decided_calls(body, lambda node: tracer._truth(node, ctx),
                                   lambda a, b: tracer._same(a, b, ctx), nested=False):
            fn = call.child_by_field_name("function")
            if fn is None:
                continue
            if fn.type == "member_expression":
                # A callback passed on an options object only runs if the callee actually invokes that property.
                receiver = fn.child_by_field_name("object")
                if receiver is None or receiver.type != "identifier" or not any(
                        isinstance(value, ObjV) and key[-1] == text(receiver, file.src)
                        for key, value in ctx.env.items() if isinstance(key, tuple)):
                    continue
            elif fn.type != "identifier":
                continue
            name = text(fn, file.src)
            args = tracer.ev.args_of(call)
            timer = name in {"setInterval", "setTimeout"} and tracer.ix.lookup(file, fn, name) is None
            expression = args[0] if timer and args else fn
            target = tracer.ev.deref(tracer._value(expression, ctx))
            if not isinstance(target, FuncV) or target.node is None:
                continue
            child = target.node.child_by_field_name("body")
            if child is None:
                continue
            next_kind = "scheduled" if timer else kind
            evidence = {"file": file.rel, "line": line_of(call)} if timer else source
            ident = (target.file.rel, target.node.start_byte)
            if ident not in origins or next_kind == "scheduled":
                origins[ident] = {"kind": next_kind, "source": evidence}
            next_ctx, signature = tracer._ctx(target), ()
            # Retain supplied callback bindings; simple startup calls only require the function identity.
            if not timer and any(_passes_callback(arg) for arg in args):
                next_ctx, _ = tracer._invocation(target, call, ctx)
                signature = (file.rel, call.start_byte)
            queue.append((target.file, child, next_kind, evidence, next_ctx, signature))
    return origins
