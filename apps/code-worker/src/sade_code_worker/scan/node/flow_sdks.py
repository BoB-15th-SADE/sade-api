"""Source-backed Contentful delivery-client calls, including clients initialized by mounted middleware."""

from .engine.node_eval import Const, FuncV
from .engine.node_index import line_of, text


CONTENTFUL_READS = {
    "getSpace", "getEntry", "getEntries", "getAsset", "getAssets", "getContentType",
    "getContentTypes", "getLocales", "getTag", "getTags", "sync",
}


def direct_contentful_read(root):
    if not root or root[0] != "contentful":
        return False
    path = root[1]
    return len(path) >= 3 and path[:2] == ("createClient", "()") and path[-1] in CONTENTFUL_READS and all(
        part in {"withAllLocales", "withoutLinkResolution", "withoutUnresolvableLinks"} for part in path[2:-1])


class ClientInitializations:
    """Only assignments reached from this API or its middleware are candidates for late-bound client reads."""
    def __init__(self, tracer):
        self.tracer = tracer
        self.assignments = set()
        self.reads = []

    def binding(self, node, ctx):
        if node is None or node.type != "identifier":
            return None
        name = text(node, ctx.file.src)
        found = self.tracer.ix.lookup(ctx.file, node, name)
        if found is not None and found.kind == "var":
            return found.file.rel, found.node.start_byte, name
        return None

    def track(self, call, fn, value, ctx, via):
        parent = call.parent
        if parent is not None and parent.type == "assignment_expression" and call == parent.child_by_field_name("right"):
            root = self.tracer.library_root(value)
            key = self.binding(parent.child_by_field_name("left"), ctx)
            if key and root and root[:2] == ("contentful", ("createClient",)):
                self.assignments.add(key)
        prop = fn.child_by_field_name("property")
        if prop is not None and text(prop, ctx.file.src) in CONTENTFUL_READS:
            self.reads.append((call, fn.child_by_field_name("object"), ctx, via))

    def from_initialization(self, node, ctx, depth=0):
        if node is None or depth > 6:
            return False
        if node.type == "identifier":
            return self.binding(node, ctx) in self.assignments
        if node.type == "parenthesized_expression" and node.named_children:
            return self.from_initialization(node.named_children[0], ctx, depth + 1)
        if node.type == "ternary_expression":
            test = self.tracer._value(node.child_by_field_name("condition"), ctx)
            arms = ("consequence", "alternative")
            if isinstance(test, Const):
                arms = (arms[0] if self.tracer.ev.truthy(test) else arms[1],)
            return all(self.from_initialization(node.child_by_field_name(k), ctx, depth + 1) for k in arms)
        if node.type != "call_expression":
            return False
        target = self.tracer._value(node.child_by_field_name("function"), ctx)
        if not isinstance(target, FuncV):
            return False
        body = target.node.child_by_field_name("body")
        if body is not None and body.type == "statement_block":
            # Do not silently discard an early return that might choose a different kind of client.
            statements = [n for n in body.named_children if n.type != "comment"]
            if len(statements) != 1 or statements[0].type != "return_statement":
                return False
            body = next(iter(statements[0].named_children), None)
        bound, _ = self.tracer._invocation(target, node, ctx)
        return self.from_initialization(body, bound, depth + 1)

    def deferred_calls(self):
        seen = set()
        for call, receiver, ctx, via in self.reads:
            key = ctx.file.rel, call.start_byte
            if key not in seen and self.assignments and self.from_initialization(receiver, ctx):
                seen.add(key)
                yield key, {"file": ctx.file.rel, "line": line_of(call)}, via
