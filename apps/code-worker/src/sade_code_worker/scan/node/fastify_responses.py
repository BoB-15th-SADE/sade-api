"""Fastify response expressions which can be attributed to the registered handler."""

import re

from .engine.node_eval import ACT, Ctx, FuncV, Unknown
from .engine.node_handler import Frame, HandlerAnalyzer
from .engine.node_index import FUNCTION_TYPES, line_of, param_patterns, pattern_names, string_value, text


def _reply_chain(node, names, file):
    calls = []
    while node is not None and node.type == "call_expression":
        member = node.child_by_field_name("function")
        if member is None or member.type != "member_expression":
            return []
        args = node.child_by_field_name("arguments")
        calls.append((text(member.child_by_field_name("property"), file.src),
                      list(args.named_children) if args is not None else []))
        node = member.child_by_field_name("object")
    return calls if node is not None and node.type == "identifier" and text(node, file.src) in names else []


def _earlier_setters(node, body, names, file):
    """Walk earlier sibling statements on the path to this return/send.

    A setter inside a branch with an unknown outcome cannot establish a value.
    A setter inside a returned send belongs to that other response.
    """
    earlier = []
    while node != body and node.parent is not None:
        parent = node.parent
        if parent.type == "statement_block":
            before = []
            for stmt in parent.named_children:
                if stmt == node:
                    break
                before.append(stmt)
            earlier.append(before)
        node = parent
    for block in reversed(earlier):
        for statement in block:
            stack = [(statement, True)]
            while stack:
                item, definite = stack.pop()
                if item.type in FUNCTION_TYPES or item.type == "return_statement":
                    continue
                if item.type == "call_expression":
                    chain = _reply_chain(item, names, file)
                    if chain:
                        if chain[0][0] not in {"send", "redirect"}:
                            for method, args in reversed(chain):
                                yield method, args, definite
                        continue
                unconditional = definite and item.type in {"expression_statement", "statement_block", "await_expression"}
                stack.extend((child, unconditional) for child in reversed(item.named_children))


def _forwarded_reply_names(adapter, wrapper, handler):
    """Identify the Fastify reply when a registered wrapper passes it in a context object."""
    if wrapper is None:
        return set()
    file, fn = wrapper.file, wrapper.node
    params = list(param_patterns(fn))
    if len(params) < 2 or params[1][1].type != "identifier":
        return set()
    marker = Unknown("Fastify reply parameter")
    env = dict(wrapper.env or {})
    env[file.rel, fn.id, text(params[1][1], file.src)] = marker
    env[ACT, file.rel, fn.id] = ("response forward", fn.id, handler.node.id)
    ctx = Ctx(file, env, wrapper.this, 1)
    stack = [fn.child_by_field_name("body")]
    while stack:
        node = stack.pop()
        if node is None or node.type in FUNCTION_TYPES:
            continue
        if node.type == "call_expression":
            target = node.child_by_field_name("function")
            if target is not None and target.type == "identifier":
                func = adapter.ev.ev(target, ctx)
                if isinstance(func, FuncV) and func.node == handler.node and func.file == handler.file:
                    args = node.child_by_field_name("arguments").named_children
                    names = set()
                    for index, pattern, _, _, _ in param_patterns(handler.node):
                        if index >= len(args):
                            continue
                        argument = adapter.ev.ev(args[index], ctx)
                        for name, path, default, _ in pattern_names(pattern, handler.file.src):
                            if adapter.ev.destructure(argument, path, default, ctx) is marker:
                                names.add(name)
                    return names
        stack.extend(reversed(node.named_children))
    return set()


def _header_entries(method, args, file):
    """Return literal header names with their value AST. None denotes a dynamic name."""
    if method in {"header", "removeHeader"}:
        return [(string_value(args[0], file.src), args[1] if len(args) > 1 else None)]
    if method == "type":
        return [("content-type", args[0])]
    if method != "headers":
        return []
    if args[0].type != "object":
        return [(None, None)]
    entries = []
    for prop in args[0].named_children:
        if prop.type == "comment":
            continue
        if prop.type == "shorthand_property_identifier":
            entries.append((text(prop, file.src), prop))
        elif prop.type == "pair":
            key = prop.child_by_field_name("key")
            name = text(key, file.src) if key.type == "property_identifier" else string_value(key, file.src)
            entries.append((name, prop.child_by_field_name("value")))
        else:
            entries.append((None, None))
    return entries


def handler_responses(adapter, handler, wrapper=None):
    if handler is None or getattr(handler, "node", None) is None:
        return []
    file, func = handler.file, handler.node
    body = func.child_by_field_name("body")
    if body is None:
        return []
    params = list(param_patterns(func))
    reply = params[1][1] if len(params) > 1 else None
    replies = {text(reply, file.src)} if reply is not None and reply.type == "identifier" else set()
    if wrapper is not None:
        replies = _forwarded_reply_names(adapter, wrapper, handler)
    frame = Frame(file, func, Ctx(file, dict(handler.env or {}), handler.this, 1))
    infer = HandlerAnalyzer(adapter.ix, adapter.ev, adapter.schemas)
    evidence = []
    stack = [body]
    while stack:
        node = stack.pop()
        if node.type in FUNCTION_TYPES:
            continue
        if node.type == "return_statement":
            expr = next(iter(node.named_children), None)
        elif node == body and node.type != "statement_block":
            expr = node
        elif node.type == "expression_statement":
            expr = next(iter(node.named_children), None)
            if expr is None or expr.type != "call_expression":
                continue
        else:
            stack.extend(reversed(node.named_children))
            continue
        while expr is not None and expr.type in {"parenthesized_expression", "await_expression", "as_expression"}:
            expr = next(iter(expr.named_children), None)
        if expr is None:
            continue
        calls = _reply_chain(expr, replies, file)
        status, media, payload = "200", None, expr
        media_set = False
        headers, headers_known = {}, True
        redirect = bool(calls and calls[0][0] == "redirect" and calls[0][1])
        if redirect:
            if calls[0][1][0].type == "number":
                continue  # Pre-v5 argument order requires version evidence.
            payload = None
            status = "302"
        elif calls and calls[0][0] == "send":
            payload = next(iter(calls[0][1]), None)
        elif calls:
            continue
        if node.type == "expression_statement" and not calls:
            continue
        earlier = _earlier_setters(node, body, replies, file) if replies else ()
        setters = [(method, args, True) for method, args in reversed(calls[1:])]
        for method, args, definite in (*earlier, *setters):
            if not args:
                continue
            if method in {"status", "code"}:
                value = text(args[0], file.src) if definite else ""
                status = value if re.fullmatch(r"[1-5]\d\d", value) else None
            for name, value in _header_entries(method, args, file):
                if not name or not definite:
                    headers_known = False
                    if not name or name.lower() == "content-type":
                        media_set, media = True, None
                    continue
                name = name.lower()
                if method == "removeHeader":
                    headers.pop(name, None)
                else:
                    headers[name] = ({"type": "array", "items": {"type": "string"}}
                                     if value is not None and value.type == "array" else {"type": "string"})
                if name == "content-type":
                    media_set = method != "removeHeader"
                    media = string_value(value, file.src) if media_set and value is not None else None
        if redirect:
            headers["location"] = {"type": "string"}
            args = calls[0][1]
            if len(args) > 1:
                value = text(args[1], file.src)
                status = value if re.fullmatch(r"[1-5]\d\d", value) else None
        if payload is None:
            schema = None
        elif media == "application/octet-stream" or (media or "").startswith(("image/", "audio/", "video/")):
            schema = {"type": "string", "format": "binary"}
        elif (media or "").startswith("text/"):
            schema = {"type": "string"}
        else:
            schema = infer.infer(payload, frame) or {"x-sade-unknown": "response payload"}
        if not calls and (not schema or not any(key in schema for key in ("type", "$ref", "oneOf", "anyOf", "allOf"))):
            continue
        if not media_set:
            media = "text/plain" if schema and schema.get("type") == "string" else (
                "application/json" if schema and schema.get("type") in ("object", "array", "number", "boolean", "integer") else None)
        evidence.append({"basis": "handler", "source": {"file": file.rel, "line": line_of(expr)},
                         "responses": {status: [{"schema": schema, "media_type": media,
                                                 "headers": headers if headers_known else None}]}})
    return evidence
