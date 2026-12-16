"""Conservative, source-backed SQL commands and physical table access."""

import re

from sqlglot import Dialect, exp, parse
from sqlglot.errors import ErrorLevel, ParseError, TokenError
from sqlglot.tokens import TokenType


_READ = {"SELECT"}
_WRITE = {"INSERT", "UPDATE", "DELETE", "MERGE", "CREATE", "ALTER", "DROP", "TRUNCATE"}
_COMMANDS = _READ | _WRITE


def command_prefix(prefix: str) -> str | None:
    """Return a complete leading keyword; an unfinished word cannot identify a command."""
    head = re.sub(r"/\*.*?\*/|--[^\n]*(?:\n|$)", " ", prefix, flags=re.S).lstrip()
    match = re.match(r"([A-Za-z]+)\s", head)
    command = match.group(1).upper() if match else None
    return command if command in _COMMANDS else None


def operation_for(command: str | None) -> str | None:
    return "read" if command in _READ else "write" if command in _WRITE else None


def _target(node: exp.Expression) -> exp.Table | None:
    target = node.args.get("this")
    if isinstance(target, exp.Schema):
        target = target.this
    return target if isinstance(target, exp.Table) else None


def _statement(tree: exp.Expression) -> dict:
    command = next((name for kind, name in (
        (exp.Select, "SELECT"), (exp.Union, "SELECT"), (exp.Except, "SELECT"),
        (exp.Intersect, "SELECT"), (exp.Insert, "INSERT"), (exp.Update, "UPDATE"),
        (exp.Delete, "DELETE"), (exp.Merge, "MERGE"), (exp.Create, "CREATE"),
        (exp.Alter, "ALTER"), (exp.Drop, "DROP"), (exp.TruncateTable, "TRUNCATE"),
    ) if isinstance(tree, kind)), None)
    if command is None:
        return {"command": None, "tables_complete": False, "tables": None}
    if isinstance(tree, (exp.Create, exp.Alter, exp.Drop)):
        supported = {"TABLE", "INDEX"} if isinstance(tree, exp.Create) else {"TABLE"}
        if tree.args.get("kind") not in supported:
            return {"command": command, "tables_complete": False, "tables": None}
    aliases = {cte.alias_or_name.lower() for cte in tree.find_all(exp.CTE)}
    targets = {}
    for node in tree.walk():
        if not isinstance(node, (exp.Insert, exp.Update, exp.Delete, exp.Merge,
                                 exp.Create, exp.Alter, exp.Drop, exp.TruncateTable)):
            continue
        target = _target(node)
        if isinstance(node, exp.Create) and node.args.get("kind") == "INDEX":
            index = node.args.get("this")
            target = index.args.get("table") if isinstance(index, exp.Index) else None
        if target:
            targets[id(target)] = "read_write" if isinstance(node, exp.Merge) else "write"
        if isinstance(node, exp.Drop):
            for table in node.args.get("tables") or []:
                if isinstance(table, exp.Table):
                    targets[id(table)] = "write"
        if isinstance(node, exp.TruncateTable):
            for table in node.expressions:
                if isinstance(table, exp.Table):
                    targets[id(table)] = "write"
    tables = []
    by_name = {}
    for table in tree.find_all(exp.Table):
        if not table.name or (not table.db and not table.catalog and table.name.lower() in aliases):
            continue
        item = {"name": table.name, "access": targets.get(id(table), "read")}
        if table.db:
            item["schema"] = table.db
        key = (item["name"], item.get("schema"))
        if key in by_name:
            previous = tables[by_name[key]]
            if previous["access"] != item["access"]:
                previous["access"] = "read_write"
        else:
            by_name[key] = len(tables)
            tables.append(item)
    return {"command": command, "tables_complete": True, "tables": tables}


def analyze_sql(sql: str | None, dialect: str | None = None) -> list[dict]:
    if not sql or len(sql) > 100_000:
        return [{"command": None, "tables_complete": False, "tables": None}]
    read = {"postgresql": "postgres", "mariadb": "mysql", "sqlserver": "tsql",
            "mssql": "tsql"}.get(dialect or "", dialect)
    if read not in Dialect.classes:
        read = None
    if read is None and ("`" in sql or re.search(r"\b(?:FROM|JOIN|UPDATE|INTO)\s*\[", sql, re.I)):
        return [{"command": command_prefix(sql), "tables_complete": False, "tables": None}]
    try:
        parse_sql = sql
        if read == "postgres":
            # JDBC's ?::type token is not accepted by SQLGlot; CAST is equivalent for analysis.
            tokens = Dialect.get_or_raise(read).tokenize(sql)
            for index in range(len(tokens) - 2, -1, -1):
                token, type_token = tokens[index:index + 2]
                if (token.token_type == TokenType.QDCOLON
                        and type_token.start == token.end + 1
                        and re.fullmatch(r"[A-Za-z_][\w]*", type_token.text)):
                    parse_sql = (parse_sql[:token.start] + f"CAST(? AS {type_token.text})"
                                 + parse_sql[type_token.end + 1:])
        trees = parse(parse_sql, read=read, error_level=ErrorLevel.RAISE)
    except (ParseError, TokenError, ValueError, RecursionError):
        return [{"command": command_prefix(sql), "tables_complete": False, "tables": None}]
    if not trees or len(trees) > 100:
        return [{"command": None, "tables_complete": False, "tables": None}]
    return [_statement(tree) if tree else {"command": None, "tables_complete": False, "tables": None}
            for tree in trees]


def operation_of_statements(statements: list[dict]) -> str | None:
    if any(item["command"] is None for item in statements):
        return None
    operations = {operation_for(item["command"]) for item in statements}
    if any(table["access"] == "write" for item in statements for table in item["tables"] or []):
        operations.add("write")
    if len(operations) == 2 or any(table["access"] == "read_write"
                                   for item in statements for table in item["tables"] or []):
        return "read_write"
    return next(iter(operations)) if operations else None


def physical_tables(statements: list[dict]) -> list[dict] | None:
    if any(not item["tables_complete"] for item in statements):
        return None
    seen = set()
    result = []
    for statement in statements:
        for table in statement["tables"] or []:
            item = {key: table[key] for key in ("name", "schema") if key in table}
            key = (item["name"], item.get("schema"))
            if key not in seen:
                seen.add(key)
                result.append(item)
    return result


def placeholder_targets(sql: str | None) -> list[tuple[str | None, bool]] | None:
    """Where each positional `?` of one INSERT or UPDATE statement goes, in text order: (column, True) for a value stored
    in that column as it is, (None, False) for a WHERE value (compared with, not stored), (None, True) for a value
    stored through an expression (LOWER(?), COALESCE(?, c)): stored, but not as itself in one known column.
    None when that is not known for every placeholder: not exactly one parsed INSERT ... (columns) VALUES or UPDATE,
    a named parameter (:email), or a placeholder anywhere else (ON CONFLICT, a CTE, UPDATE ... FROM, LIMIT)."""
    if not sql or len(sql) > 100_000 or "`" in sql or re.search(r"\b(?:FROM|JOIN|UPDATE|INTO)\s*\[", sql, re.I):
        return None
    try:
        trees = [tree for tree in parse(sql, error_level=ErrorLevel.RAISE) if tree is not None]
    except (ParseError, TokenError, ValueError, RecursionError):
        return None
    if len(trees) != 1:
        return None
    tree = trees[0]
    placeholders = list(tree.find_all(exp.Placeholder))
    if not placeholders or any(item.this is not None for item in placeholders):
        return None

    def inside(node: exp.Expression) -> list[tuple[str | None, bool]]:
        return [(None, True) for _ in node.find_all(exp.Placeholder)]

    found: list[tuple[str | None, bool]] = []
    if isinstance(tree, exp.Insert):
        schema, values = tree.this, tree.expression
        if not isinstance(schema, exp.Schema) or not isinstance(values, exp.Values):
            return None                             # INSERT INTO t VALUES (?): the columns are not named
        columns = [item.name for item in schema.expressions]
        if not columns or not all(columns):
            return None
        for row in values.expressions:
            if not isinstance(row, exp.Tuple) or len(row.expressions) != len(columns):
                return None
            for column, item in zip(columns, row.expressions):
                found.extend([(column, True)] if isinstance(item, exp.Placeholder) else inside(item))
    elif isinstance(tree, exp.Update):
        for item in tree.expressions:
            if (isinstance(item, exp.EQ) and isinstance(item.this, exp.Column) and item.this.name
                    and isinstance(item.expression, exp.Placeholder)):
                found.append((item.this.name, True))
            else:
                found.extend(inside(item))
        where = tree.args.get("where")
        found.extend((None, False) for _ in (where.find_all(exp.Placeholder) if where else ()))
    else:
        return None
    return found if len(found) == len(placeholders) else None
