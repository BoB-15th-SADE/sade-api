"""Which library a receiver comes from, read from TypeScript type annotations when its value cannot be followed.

  (app: FastifyInstance, deps: Deps) => … deps.db.select()…
  interface Deps { db: Db; kv: Kv }          (or a type literal / class fields)
  type Db = PgDatabase<PgQueryResultHKT, typeof schema>   // import type { PgDatabase } from 'drizzle-orm/pg-core'
  type Kv = Redis                                          // import Redis from 'ioredis'
=> deps.db is a drizzle-orm client, deps.kv an ioredis client.
The parameter (or variable) annotation is followed through interfaces, type aliases, type literals and class
fields, across imports (relative files and workspace packages), until a type imported from a package. `X | undefined`
and `X | null` are read as X; any other union, or a type that cannot be found, gives no answer (nothing guessed).
"""

from sade_code_worker.scan.node.engine.node_index import FUNCTION_TYPES, param_patterns, text

DECLARATIONS = ("interface_declaration", "type_alias_declaration", "class_declaration", "abstract_class_declaration")


class TypeIndex:
    def __init__(self, ix):
        self.ix = ix

    # ---------- the receiver chain ----------
    def root_chain(self, node, src):
        """deps.db.select().from(t) -> (identifier node `deps`, ['db', 'select', '()', 'from'])"""
        names = []
        current = node
        while current is not None:
            if current.type == "call_expression":
                names.insert(0, "()")
                current = current.child_by_field_name("function")
            elif current.type == "member_expression":
                names.insert(0, text(current.child_by_field_name("property"), src))
                current = current.child_by_field_name("object")
            elif current.type in ("parenthesized_expression", "non_null_expression", "as_expression", "await_expression"):
                current = current.named_children[0] if current.named_children else None
            else:
                break
        if current is None or current.type not in ("identifier", "this"):
            return None, names
        return current, names

    def library_of(self, f, callee) -> tuple[str, list[str]] | None:
        """(package, member names after the typed value) for a call's callee, or None."""
        root, names = self.root_chain(callee, f.src)
        if root is None or root.type != "identifier":
            return None
        type_node, type_file = self.annotation(f, root, text(root, f.src))
        if type_node is None:
            return None
        consumed = 0
        for name in names:
            if name == "()":
                break
            found = self.package_of(type_node, type_file)
            if found is not None:
                return found, names[consumed:]
            type_node, type_file = self.member_type(type_node, type_file, name)
            if type_node is None:
                return None
            consumed += 1
        found = self.package_of(type_node, type_file)
        return (found, names[consumed:]) if found is not None else None

    # ---------- annotations ----------
    def annotation(self, f, node, name):
        binding = self.ix.lookup(f, node, name)
        if binding is None:
            return None, None
        if binding.kind == "param" and binding.node is not None and binding.node.type in FUNCTION_TYPES:
            for _, pattern, type_node, _, _ in param_patterns(binding.node):
                if pattern is not None and pattern.type == "identifier" and text(pattern, binding.file.src) == name:
                    return _unwrap(type_node), binding.file
        if binding.kind in ("var", "decl") and binding.node is not None and binding.node.type == "variable_declarator":
            type_node = binding.node.child_by_field_name("type")
            return _unwrap(type_node), binding.file
        if binding.kind == "import" and binding.spec and binding.imported not in ("default", "*", "cjs", ""):
            # import { stripe } from './stripe' where `let stripe: Stripe | null = null` is set later
            target_rel = self.ix.resolve_module(f.rel, binding.spec)
            target = self.ix.files.get(target_rel) if target_rel else None
            for node in target.root.named_children if target is not None else []:
                inner = node.named_children[-1] if node.type == "export_statement" and node.named_children else node
                if inner is None or inner.type not in ("lexical_declaration", "variable_declaration"):
                    continue
                for declarator in inner.named_children:
                    if declarator.type == "variable_declarator" and \
                            text(declarator.child_by_field_name("name"), target.src) == binding.imported:
                        return _unwrap(declarator.child_by_field_name("type")), target
        return None, None

    def member_type(self, type_node, f, name):
        declaration, decl_file = self.declaration(type_node, f)
        body = None
        if declaration is None and type_node is not None and type_node.type == "object_type":
            body, decl_file = type_node, f
        elif declaration is not None:
            if declaration.type == "type_alias_declaration":
                value = _unwrap(declaration.child_by_field_name("value"))
                if value is not None and value.type == "object_type":
                    body = value
                elif value is not None:
                    return self.member_type(value, decl_file, name)
            else:
                body = declaration.child_by_field_name("body")
        for member in body.named_children if body is not None else []:
            if member.type in ("property_signature", "public_field_definition") and \
                    text(member.child_by_field_name("name"), decl_file.src) == name:
                return _unwrap(member.child_by_field_name("type")), decl_file
        return None, None

    def declaration(self, type_node, f, depth=0):
        """The interface / type alias / class a type reference names, in this file or through its import."""
        name = _type_name(type_node, f)
        if name is None or depth > 8:
            return None, None
        local = self._local(f, name)
        if local is not None:
            return local, f
        binding = f.imports.get(name)
        if binding is None or not binding.spec:
            return None, None
        target_rel = self.ix.resolve_module(f.rel, binding.spec)
        target = self.ix.files.get(target_rel) if target_rel else None
        if target is None:
            return None, None
        imported = binding.imported if binding.imported not in ("default", "*", "cjs", "") else name
        found = self._local(target, imported)
        if found is not None:
            return found, target
        for star in getattr(target, "star_exports", []) or []:         # export * from './deps'
            spec = star[0] if isinstance(star, tuple) else star
            again_rel = self.ix.resolve_module(target.rel, spec) if isinstance(spec, str) else None
            again = self.ix.files.get(again_rel) if again_rel else None
            if again is not None and self._local(again, imported) is not None:
                return self._local(again, imported), again
        return None, None

    def _local(self, f, name):
        for node in f.root.named_children:
            inner = node.named_children[-1] if node.type == "export_statement" and node.named_children else node
            if inner is not None and inner.type in DECLARATIONS and \
                    text(inner.child_by_field_name("name"), f.src) == name:
                return inner
        return None

    def package_of(self, type_node, f, depth=0):
        """The package a type comes from: an imported type, or an alias whose value is one."""
        name = _type_name(type_node, f)
        if name is None or depth > 8:
            return None
        binding = f.imports.get(name)
        if binding is not None and binding.spec and not binding.spec.startswith((".", "/")) \
                and self.ix.resolve_module(f.rel, binding.spec) is None:
            return binding.spec
        declaration, decl_file = self.declaration(type_node, f)
        if declaration is not None and declaration.type == "type_alias_declaration":
            return self.package_of(_unwrap(declaration.child_by_field_name("value")), decl_file, depth + 1)
        return None


def _unwrap(node):
    """type_annotation -> its type; `X | undefined` / `X | null` -> X."""
    while node is not None and node.type in ("type_annotation", "parenthesized_type", "readonly_type"):
        node = node.named_children[-1] if node.named_children else None
    if node is not None and node.type == "union_type":
        parts = [child for child in node.named_children
                 if not (child.type in ("predefined_type", "literal_type") and child.text in (b"undefined", b"null"))]
        if len(parts) == 1:
            return _unwrap(parts[0])
        return None
    return node


def _type_name(node, f):
    node = _unwrap(node)
    if node is None:
        return None
    if node.type == "generic_type":
        node = node.child_by_field_name("name") or (node.named_children[0] if node.named_children else None)
    if node is not None and node.type in ("type_identifier", "identifier"):
        return text(node, f.src)
    if node is not None and node.type == "nested_type_identifier":
        return text(node, f.src).rsplit(".", 1)[-1]
    return None
