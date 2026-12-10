"""Express-style handler bodies: request reads, response writes, thrown / forwarded errors and value shapes.

The handler is read, not run: `req.params.x`, destructuring of req.body / req.query, `req.get('X')`, typed Request
generics, validation calls (`schema.parse(req.body)`), `res.status(201).json(obj)` chains, helpers that receive `res`,
`next(createError(404))` and `throw new NotFoundError()` are collected with evidence. Shapes of returned values come from
object literals, TypeScript annotations, ORM model calls (mongoose / Sequelize / Prisma / TypeORM) and source functions.
"""
from dataclasses import dataclass, field
import copy
import re

from .node_index import text, line_of, string_value, param_patterns, pattern_names, FUNCTION_TYPES
from .node_eval import (Ctx, Const, Unknown, ObjV, ArrV, FuncV, ExtV, ClassV, InstV, CallV, MemberV, is_unknown, activate)
from .node_schema import unknown, nullable, merge_object, OBJECT_ID, VALIDATOR_LIBS, decorators_of, decorator_parts

STATUS_NAMES = {'CONTINUE': 100, 'SWITCHING_PROTOCOLS': 101, 'OK': 200, 'CREATED': 201, 'ACCEPTED': 202,
                'NON_AUTHORITATIVE_INFORMATION': 203, 'NO_CONTENT': 204, 'RESET_CONTENT': 205, 'PARTIAL_CONTENT': 206,
                'MULTIPLE_CHOICES': 300, 'MOVED_PERMANENTLY': 301, 'FOUND': 302, 'MOVED_TEMPORARILY': 302, 'SEE_OTHER': 303,
                'NOT_MODIFIED': 304, 'TEMPORARY_REDIRECT': 307, 'PERMANENT_REDIRECT': 308, 'BAD_REQUEST': 400,
                'UNAUTHORIZED': 401, 'PAYMENT_REQUIRED': 402, 'FORBIDDEN': 403, 'NOT_FOUND': 404, 'METHOD_NOT_ALLOWED': 405,
                'NOT_ACCEPTABLE': 406, 'PROXY_AUTHENTICATION_REQUIRED': 407, 'REQUEST_TIMEOUT': 408, 'CONFLICT': 409, 'GONE': 410,
                'LENGTH_REQUIRED': 411, 'PRECONDITION_FAILED': 412, 'PAYLOAD_TOO_LARGE': 413, 'REQUEST_TOO_LONG': 413,
                'URI_TOO_LONG': 414, 'UNSUPPORTED_MEDIA_TYPE': 415, 'I_AM_A_TEAPOT': 418, 'IM_A_TEAPOT': 418,
                'UNPROCESSABLE_ENTITY': 422, 'UNPROCESSABLE_CONTENT': 422, 'LOCKED': 423, 'FAILED_DEPENDENCY': 424,
                'PRECONDITION_REQUIRED': 428, 'TOO_MANY_REQUESTS': 429, 'INTERNAL_SERVER_ERROR': 500, 'NOT_IMPLEMENTED': 501,
                'BAD_GATEWAY': 502, 'SERVICE_UNAVAILABLE': 503, 'GATEWAY_TIMEOUT': 504}
ERROR_CLASS_STATUS = {'BadRequest': 400, 'Unauthorized': 401, 'Unauthenticated': 401, 'PaymentRequired': 402, 'Forbidden': 403,
                      'NotFound': 404, 'MethodNotAllowed': 405, 'NotAcceptable': 406, 'RequestTimeout': 408, 'Conflict': 409,
                      'Gone': 410, 'PreconditionFailed': 412, 'PayloadTooLarge': 413, 'UnsupportedMediaType': 415,
                      'ImATeapot': 418, 'UnprocessableEntity': 422, 'Unprocessable': 422, 'Locked': 423, 'TooManyRequests': 429,
                      'InternalServerError': 500, 'Internal': 500, 'NotImplemented': 501, 'BadGateway': 502,
                      'ServiceUnavailable': 503, 'GatewayTimeout': 504, 'Validation': 400, 'Authentication': 401,
                      'Authorization': 403, 'Duplicate': 409, 'AlreadyExists': 409, 'Misdirected': 421}
BOOM = {'badRequest': 400, 'unauthorized': 401, 'paymentRequired': 402, 'forbidden': 403, 'notFound': 404, 'methodNotAllowed': 405,
        'notAcceptable': 406, 'proxyAuthRequired': 407, 'clientTimeout': 408, 'conflict': 409, 'resourceGone': 410,
        'lengthRequired': 411, 'preconditionFailed': 412, 'entityTooLarge': 413, 'uriTooLong': 414, 'unsupportedMediaType': 415,
        'rangeNotSatisfiable': 416, 'expectationFailed': 417, 'teapot': 418, 'badData': 422, 'locked': 423, 'failedDependency': 424,
        'preconditionRequired': 428, 'tooManyRequests': 429, 'illegal': 451, 'internal': 500, 'badImplementation': 500,
        'notImplemented': 501, 'badGateway': 502, 'serverUnavailable': 503, 'gatewayTimeout': 504}
NEST_EXCEPTIONS = {'BadRequestException': 400, 'UnauthorizedException': 401, 'NotFoundException': 404, 'ForbiddenException': 403,
                   'NotAcceptableException': 406, 'RequestTimeoutException': 408, 'ConflictException': 409, 'GoneException': 410,
                   'HttpVersionNotSupportedException': 505, 'PayloadTooLargeException': 413, 'UnsupportedMediaTypeException': 415,
                   'UnprocessableEntityException': 422, 'InternalServerErrorException': 500, 'NotImplementedException': 501,
                   'ImATeapotException': 418, 'MethodNotAllowedException': 405, 'BadGatewayException': 502,
                   'ServiceUnavailableException': 503, 'GatewayTimeoutException': 504, 'PreconditionFailedException': 412,
                   'MisdirectedException': 421}
MANY = {'find', 'findAll', 'findMany', 'findBy', 'distinct', 'aggregate', 'findWhere', 'query', 'getMany', 'fetchAll'}
ONE = {'findById', 'findOne', 'findByPk', 'findUnique', 'findFirst', 'findOneBy', 'findUniqueOrThrow', 'findFirstOrThrow',
       'findOneOrFail', 'findOneByOrFail', 'create', 'save', 'upsert', 'findByIdAndUpdate', 'findOneAndUpdate', 'findByIdAndDelete',
       'findOneAndDelete', 'findByIdAndRemove', 'findOneAndRemove', 'findOneAndReplace', 'getOne', 'insert', 'preload', 'reload',
       'merge', 'softRemove', 'remove', 'restore', 'increment', 'decrement', 'getOrCreate'}
PRISMA_ONE = {'findUnique', 'findFirst', 'findUniqueOrThrow', 'findFirstOrThrow', 'create', 'update', 'upsert', 'delete'}
COUNTS = {'count', 'countDocuments', 'estimatedDocumentCount', 'countBy'}
QUERY_PASS = {'populate', 'sort', 'limit', 'skip', 'lean', 'exec', 'select', 'where', 'equals', 'gt', 'gte', 'lt', 'lte', 'in',
              'nin', 'orFail', 'session', 'collation', 'hint', 'then', 'catch', 'finally', 'setOptions', 'or', 'and', 'regex',
              'sortBy', 'offset', 'order', 'returning', 'transacting'}
STRING_METHODS = {'toString', 'toLowerCase', 'toUpperCase', 'trim', 'join', 'toFixed', 'padStart', 'padEnd', 'replace', 'replaceAll',
                  'substring', 'substr', 'toLocaleString', 'toLocaleDateString', 'toDateString', 'charAt', 'normalize', 'trimStart', 'trimEnd'}
EXPRESS_VALIDATOR_ERRORS = {'type': 'array', 'x-sade-origin': 'well-known-type express-validator ValidationError[]',
                            'items': {'type': 'object', 'properties': {'type': {'type': 'string'}, 'msg': {'type': 'string'},
                                                                       'path': {'type': 'string'}, 'location': {'type': 'string'},
                                                                       'value': {}}}}
MULTER_FILE = {'fieldname': {'type': 'string'}, 'originalname': {'type': 'string'}, 'encoding': {'type': 'string'},
               'mimetype': {'type': 'string'}, 'size': {'type': 'integer'}, 'destination': {'type': 'string'},
               'filename': {'type': 'string'}, 'path': {'type': 'string'}, 'buffer': {'type': 'string', 'format': 'binary'}}
SHORT_MEDIA = {'json': 'application/json', 'html': 'text/html', 'text': 'text/plain', 'txt': 'text/plain', 'xml': 'application/xml',
               'csv': 'text/csv', 'pdf': 'application/pdf', 'js': 'application/javascript', 'png': 'image/png', 'bin': 'application/octet-stream'}
REQ_LOCATIONS = {'params': 'path', 'query': 'query', 'body': 'body', 'headers': 'header', 'cookies': 'cookie', 'signedCookies': 'cookie'}
VALIDATION_METHODS = {
    'joi': {'validate', 'validateAsync'},
    'zod': {'parse', 'safeParse', 'parseAsync', 'safeParseAsync'},
    'yup': {'validate', 'validateSync', 'isValid', 'isValidSync', 'cast'},
}
SCHEMA_METHODS = set().union(*VALIDATION_METHODS.values())


def merge_nested(a, b, depth=0):
    """Union of two object schemas built from nested reads (`req.body.user.name` + `req.body.user.address.city`)."""
    out = dict(a)
    props = dict(a.get('properties') or {})
    for k, v in (b.get('properties') or {}).items():
        if k in props and isinstance(props[k], dict) and props[k].get('properties') and v.get('properties') and depth < 8:
            props[k] = merge_nested(props[k], v, depth + 1)
        elif k not in props or not props[k]:
            props[k] = v
    out['properties'] = props
    return out


def status_from_name(name):
    name = name.rsplit('.', 1)[-1]
    if name in STATUS_NAMES: return STATUS_NAMES[name]
    up = re.sub(r'([a-z0-9])([A-Z])', r'\1_\2', name).upper()
    if up in STATUS_NAMES: return STATUS_NAMES[up]
    if re.fullmatch(r'HTTP_\d{3}(_\w+)?', name): return int(name[5:8])
    if re.fullmatch(r'(HTTP_)?STATUS_\w+', up):
        rest = re.sub(r'^(HTTP_)?STATUS_', '', up)
        return STATUS_NAMES.get(rest)
    return None


def error_class_status(name):
    base = re.sub(r'(Http)?(Exception|Error)$', '', name)
    if name in NEST_EXCEPTIONS: return NEST_EXCEPTIONS[name]
    if base in ERROR_CLASS_STATUS: return ERROR_CLASS_STATUS[base]
    for key, st in ERROR_CLASS_STATUS.items():
        if base.endswith(key) and len(key) > 4: return st
    return None


@dataclass
class Frame:
    file: object
    func: object
    ctx: object
    subst: dict = field(default_factory=dict)        # name -> (node, Frame)
    req: set = field(default_factory=set)
    res: set = field(default_factory=set)
    nxt: set = field(default_factory=set)
    aliases: dict = field(default_factory=dict)      # local name -> request location ('body', 'query', ...)
    parent: object = None
    depth: int = 0
    label: str = ''
    validation_detached: bool = False
    argument_depths: dict = field(default_factory=dict)  # caller depths for function-result actual arguments
    argument_call: object = None


@dataclass
class HandlerFacts:
    params: dict = field(default_factory=dict)        # (in, name) -> entry
    body_fields: dict = field(default_factory=dict)   # name -> (schema, required, evidence)
    body_schemas: list = field(default_factory=list)  # (schema, evidence, origin)
    body_whole: list = field(default_factory=list)    # evidence of whole-body reads
    files: dict = field(default_factory=dict)         # field name -> (schema, evidence)
    responses: list = field(default_factory=list)     # dicts: status, media, schema, evidence, origin, extra
    diagnostics: list = field(default_factory=list)
    query_whole: bool = False
    uses_user: bool = False
    typed_response: object = None
    validation_origins: set = field(default_factory=set)


class HandlerAnalyzer:
    def __init__(self, index, evaluator, schemas, *, response_evidence=False):
        self.ix = index
        self.ev = evaluator
        self.sc = schemas
        self._class_status_cache = {}
        self._validation_writes = {}
        self._request_rebindings = {}
        self._source_return_depth = 0
        self.response_evidence = response_evidence
        from .node_mongoose_serialization import MongooseSerialization
        self.mongoose_serialization = MongooseSerialization(schemas)

    # ---------- entry ----------
    def frame_for(self, fv, label=''):
        f = fv.file
        node = fv.node
        env = activate(fv.env, f, node)
        frame = Frame(f, node, Ctx(f, env, fv.this, 1), label=label)
        params = param_patterns(node)
        for i, pattern, tnode, default, decs in params:
            if pattern is None: continue
            if i == 0 and pattern.type == 'object_pattern':
                for name, path, d, _ in pattern_names(pattern, f.src):
                    if path and path[0] in REQ_LOCATIONS:
                        if len(path) == 1: frame.aliases[name] = path[0]
                    elif path and path[0] in ('file', 'files', 'user', 'get', 'header'):
                        frame.aliases[name] = path[0]
                continue
            if pattern.type != 'identifier': continue
            name = text(pattern, f.src)
            if i == 0: frame.req.add(name)
            elif i == 1: frame.res.add(name)
            elif i == 2: frame.nxt.add(name)
        return frame

    def analyze(self, fv, facts=None, label='', skip=None):
        """Request / response facts of a handler; `skip` holds ids of statement nodes not walked (branches of a req.method
        dispatch that belong to other methods)."""
        facts = facts or HandlerFacts()
        frame = self.frame_for(fv, label)
        frame.facts = facts
        if skip: frame.skip = set(skip)
        self.typed_request(fv, frame, facts)
        body = fv.node.child_by_field_name('body')
        if body is None: return facts
        self.walk(body, frame, facts)
        if body.type != 'statement_block' and frame.res:
            pass
        return facts

    # ---------- typed requests ----------
    def typed_request(self, fv, frame, facts):
        f = fv.file
        params = param_patterns(fv.node)
        req_type = params[0][2] if params else None
        res_type = params[1][2] if len(params) > 1 else None
        handler_type = None
        p = fv.node.parent
        if p is not None and p.type == 'variable_declarator':
            ta = p.child_by_field_name('type')
            if ta is not None and ta.named_children: handler_type = ta.named_children[0]
        gen = None
        if handler_type is not None and handler_type.type == 'generic_type' and \
                text(handler_type.child_by_field_name('name'), f.src).rsplit('.', 1)[-1] in ('RequestHandler', 'Handler', 'AsyncRequestHandler'):
            gen = handler_type
        if req_type is not None and req_type.type == 'generic_type' and \
                text(req_type.child_by_field_name('name'), f.src).rsplit('.', 1)[-1] == 'Request':
            gen = req_type
        if gen is not None:
            targs = gen.child_by_field_name('type_arguments')
            args = [c for c in (targs.named_children if targs is not None else []) if c.type != 'comment']
            ev = f.evidence(gen, 'ts-request-generic')
            if len(args) > 0 and not self.empty_type(args[0], f): self.location_schema(self.sc.ts(args[0], f), 'path', facts, ev, 'ts-request-params')
            if len(args) > 1 and gen is handler_type and not self.empty_type(args[1], f): facts.typed_response = (self.sc.ts(args[1], f), ev)
            if len(args) > 2 and not self.empty_type(args[2], f): self.body_schema(self.sc.ts(args[2], f), facts, ev, 'ts-request-body')
            if len(args) > 3 and not self.empty_type(args[3], f): self.location_schema(self.sc.ts(args[3], f), 'query', facts, ev, 'ts-request-query')
        elif req_type is not None and text(req_type, f.src).rsplit('.', 1)[-1] not in ('Request', 'any', 'IncomingMessage'):
            s = self.sc.deref(self.sc.ts(req_type, f))
            props = s.get('properties') or {}
            ev = f.evidence(req_type, 'ts-request-type')
            for key, where in (('params', 'path'), ('query', 'query'), ('headers', 'header'), ('cookies', 'cookie')):
                if key in props: self.location_schema(props[key], where, facts, ev, 'ts-request-' + key)
            if 'body' in props: self.body_schema(props['body'], facts, ev, 'ts-request-body')
        if res_type is not None and res_type.type == 'generic_type' and \
                text(res_type.child_by_field_name('name'), f.src).rsplit('.', 1)[-1] == 'Response':
            targs = res_type.child_by_field_name('type_arguments')
            args = [c for c in (targs.named_children if targs is not None else []) if c.type != 'comment']
            if args: facts.typed_response = (self.sc.ts(args[0], f), f.evidence(res_type, 'ts-response-generic'))

    def empty_type(self, t, f):
        raw = re.sub(r'\s', '', text(t, f.src))
        return raw in ('{}', 'any', 'unknown', 'never', 'object', 'Record<string,never>', 'Record<string,unknown>', 'Record<string,any>',
                       'void', 'undefined', 'null', 'ParamsDictionary', 'core.ParamsDictionary', 'ParsedQs', 'qs.ParsedQs')

    def location_schema(self, schema, where, facts, ev, binding):
        s = self.sc.deref(schema)
        req = set(s.get('required') or [])
        for name, ps in (s.get('properties') or {}).items():
            ps = {k: v for k, v in ps.items() if k != 'x-sade-evidence'}
            self.add_param(facts, where, name, ps, ev, binding, required=(name in req) or where == 'path', strong=True)

    def body_schema(self, schema, facts, ev, origin):
        if not schema or schema.get('x-sade-unknown') and not schema.get('properties'):
            facts.body_whole.append(ev)
            return
        facts.body_schemas.append((schema, ev, origin))

    def add_param(self, facts, where, name, schema, ev, binding, required=False, strong=False, description=None):
        key = (where, name)
        cur = facts.params.get(key)
        if cur is None:
            entry = {'name': name, 'in': where, 'required': bool(required) or where == 'path', 'schema': schema or {'type': 'string'},
                     'x-sade-evidence': [ev], 'x-sade-binding': binding}
            if description: entry['description'] = description; entry['x-sade-description-origin'] = 'jsdoc'
            facts.params[key] = entry
            return entry
        if ev not in cur['x-sade-evidence']: cur['x-sade-evidence'].append(ev)
        if not strong and schema and 'default' in schema and 'default' not in cur['schema'] and '$ref' not in cur['schema'] and \
                (cur['schema'].get('enum') is None or schema['default'] in cur['schema']['enum']):
            cur['schema'] = {**cur['schema'], 'default': schema['default']}     # `const { sort = 'asc' } = req.query` with a typed query
        if strong or (cur['schema'] == {'type': 'string'} and schema and schema != {'type': 'string'}):
            if schema: cur['schema'] = {**cur['schema'], **schema} if not strong else schema
            cur['x-sade-binding'] = binding if strong else cur['x-sade-binding']
        if required: cur['required'] = True
        return cur

    # ---------- body walk ----------
    def walk(self, root, frame, facts, *, validation_only=False):
        stack = [root]
        skip = frame.__dict__.get('skip')
        while stack:
            n = stack.pop()
            if skip and n.id in skip: continue
            t = n.type
            if validation_only:
                if t in FUNCTION_TYPES: continue
                if t == 'call_expression': self.call(n, frame, facts, validation_only=True)
            elif t == 'member_expression' or t == 'subscript_expression':
                if self.request_member(n, frame, facts): continue
            elif t == 'call_expression':
                self.call(n, frame, facts)
            elif t == 'variable_declarator':
                self.declarator(n, frame, facts)
            elif t == 'throw_statement':
                c = n.named_children[0] if n.named_children else None
                if c is not None: self.error_response(c, frame, facts, 'throw')
            elif t == 'return_statement' and frame.depth == 0 and frame.label == 'nest':
                pass
            elif t == 'as_expression':
                self.cast(n, frame, facts)
            stack.extend(reversed(n.named_children))

    def req_root(self, node, frame, *, follow_arguments=False):
        """Return the location and member path under `req`, optionally through helper arguments."""
        names = []
        cur = node
        while cur is not None and cur.type in ('member_expression', 'subscript_expression', 'non_null_expression', 'parenthesized_expression'):
            if cur.type == 'member_expression':
                names.insert(0, text(cur.child_by_field_name('property'), frame.file.src))
                cur = cur.child_by_field_name('object')
            elif cur.type == 'subscript_expression':
                idx = cur.child_by_field_name('index')
                sv = string_value(idx, frame.file.src)
                names.insert(0, sv if sv is not None else '[computed]')
                cur = cur.child_by_field_name('object')
            else:
                cur = cur.named_children[0] if cur.named_children else None
        if cur is None: return None
        if cur.type == 'identifier':
            name = text(cur, frame.file.src)
            if follow_arguments and self.own_param(cur, frame):
                if frame.depth and self.validation_binding_written(cur, frame.file): return None
                arg = frame.subst.get(name)
                if arg is not None and arg[1] is not frame:  # defaults do not inherit request provenance
                    if names: return None
                    origin = self.req_root(*arg, follow_arguments=True)
                    return origin if origin in (['body'], ['query']) else None
            if name in frame.req and self.own_param(cur, frame):
                return names
            if name in frame.aliases and (not follow_arguments or names):
                return [frame.aliases[name]] + names
        return None

    def request_member(self, n, frame, facts):
        # only the outermost member of a chain is processed
        p = n.parent
        if p is not None and p.type in ('member_expression', 'subscript_expression') and p.child_by_field_name('object') == n:
            return False
        names = self.req_root(n, frame)
        if names is None: return False
        if p is not None and p.type == 'call_expression' and p.child_by_field_name('function') == n:
            return False   # req.get('X') etc. handled as a call
        self.request_read(names, n, frame, facts)
        return True

    def conversion_type(self, node, frame):
        p = node.parent
        while p is not None and p.type in ('parenthesized_expression', 'as_expression', 'non_null_expression'):
            node, p = p, p.parent
        if p is not None and p.type == 'arguments':
            call = p.parent
            fn = call.child_by_field_name('function') if call is not None else None
            name = text(fn, frame.file.src) if fn is not None else ''
            if name in ('parseInt', 'Number.parseInt'): return {'type': 'integer'}
            if name in ('Number', 'parseFloat', 'Number.parseFloat', '+'): return {'type': 'number'}
            if name in ('Boolean',): return {'type': 'boolean'}
            if name in ('String',): return {'type': 'string'}
            if name.endswith('Types.ObjectId') or name.endswith('isValidObjectId') or name.endswith('ObjectId.isValid'):
                return dict(OBJECT_ID)
        if p is not None and p.type == 'unary_expression' and text(p, frame.file.src).startswith('+'): return {'type': 'number'}
        if p is not None and p.type == 'binary_expression':
            other = p.child_by_field_name('right') if p.child_by_field_name('left') == node else p.child_by_field_name('left')
            if other is not None and other.type in ('true', 'false') or string_value(other, frame.file.src) in ('true', 'false'):
                return {'type': 'boolean'} if other.type in ('true', 'false') else None
        return None

    def request_read(self, names, node, frame, facts):
        f = frame.file
        ev = f.evidence(node, 'request-read')
        if not names: return
        loc = names[0]
        if loc in ('user', 'auth', 'session'):
            facts.uses_user = True
            return
        if loc in ('file',):
            facts.files.setdefault('[file]', ({'type': 'string', 'format': 'binary'}, ev))
            return
        if loc in ('files',):
            facts.files.setdefault('[files]', ({'type': 'array', 'items': {'type': 'string', 'format': 'binary'}}, ev))
            return
        if loc not in REQ_LOCATIONS: return
        where = REQ_LOCATIONS[loc]
        if len(names) == 1:
            if where == 'body':
                cast = self.enclosing_cast(node, frame)
                if cast is None: facts.body_whole.append(ev)
            elif where == 'query':
                facts.query_whole = True
            return
        name = names[1]
        if name == '[computed]': return
        if where == 'body' and name in ('length', 'forEach', 'map', 'filter', 'some', 'every', 'reduce', 'slice', 'find', 'flat', 'concat'):
            facts.__dict__['body_array'] = True
            facts.body_whole.append(ev)
            return
        if where == 'body' and name in ('hasOwnProperty', 'toString', 'constructor'):
            return
        if where == 'body':
            schema = self.conversion_type(node, frame) if len(names) == 2 else self.nested_read(names[2:], node, frame)
            self.body_field(facts, name, schema, False, ev)
            return
        if where == 'header':
            name = name.lower()
        schema = self.conversion_type(node, frame) or {'type': 'string'}
        self.add_param(facts, where, name, schema, ev, 'req.' + loc)

    def nested_read(self, rest, node, frame):
        """`req.body.user.address.city` -> {user: {address: {city}}} (the part below the top-level field)."""
        keys = []
        leaf = None
        for k in rest:
            if k in ('length', 'forEach', 'map', 'filter', 'some', 'every', 'reduce', 'slice', 'find', 'includes', 'push', 'join'):
                leaf = {'type': 'array'}; break
            if k in STRING_METHODS: leaf = {'type': 'string'}; break
            if k == '[computed]' or k in ('hasOwnProperty', 'constructor'): leaf = {'type': 'object'}; break
            keys.append(k)
        if leaf is None: leaf = self.conversion_type(node, frame) if len(keys) == len(rest) else None
        if not leaf: leaf = unknown('untyped-request-field', 'Field read from req.body; type not declared in source.')
        if not keys: return leaf if leaf else {'type': 'object'}
        for k in reversed(keys):
            leaf = {'type': 'object', 'properties': {k: leaf}}
        return leaf

    def body_field(self, facts, name, schema, required, ev):
        cur = facts.body_fields.get(name)
        if cur is None:
            facts.body_fields[name] = (schema or {}, required, ev)
        else:
            s, r, e = cur
            if schema and (not s or s.get('x-sade-unknown')): s = schema
            elif schema and s.get('properties') and schema.get('properties') and '$ref' not in s:
                s = merge_nested(s, schema)
            facts.body_fields[name] = (s, r or required, e)

    def enclosing_cast(self, node, frame):
        p = node.parent
        while p is not None and p.type in ('parenthesized_expression', 'non_null_expression'):
            p = p.parent
        if p is not None and p.type in ('as_expression', 'satisfies_expression'): return p
        if p is not None and p.type == 'variable_declarator' and p.child_by_field_name('type') is not None: return p
        return None

    def cast(self, n, frame, facts):
        expr = n.named_children[0] if n.named_children else None
        if expr is None: return
        names = self.req_root(expr, frame) if expr.type in ('member_expression', 'subscript_expression') else None
        tnode = n.named_children[-1]
        if names and len(names) == 1:
            where = REQ_LOCATIONS.get(names[0])
            ev = frame.file.evidence(n, 'ts-cast')
            s = self.sc.ts(tnode, frame.file)
            if where == 'body': self.body_schema(s, facts, ev, 'ts-cast')
            elif where in ('query', 'path'): self.location_schema(s, where, facts, ev, 'ts-cast')
        elif names and len(names) == 2 and REQ_LOCATIONS.get(names[0]) in ('query', 'path', 'header') and isinstance(names[1], str):
            # const tags = req.query.tags as string[] | undefined
            s = {k: v for k, v in self.sc.deref(self.sc.ts(tnode, frame.file)).items() if k != 'x-sade-evidence'}
            alts = [a for a in (s.get('anyOf') or []) if a.get('type') != 'null']
            if len(alts) == 1 and len(s.get('anyOf')) == 2: s = alts[0]
            if s.get('type') in ('string', 'integer', 'number', 'boolean', 'array') and '$ref' not in s:
                where = REQ_LOCATIONS[names[0]]
                self.add_param(facts, where, names[1].lower() if where == 'header' else names[1], s, frame.file.evidence(n, 'ts-cast'), 'ts-cast', strong=True)

    def declarator(self, d, frame, facts):
        f = frame.file
        value = d.child_by_field_name('value')
        if value is None: return
        inner = value
        while inner.type in ('await_expression', 'parenthesized_expression', 'as_expression', 'non_null_expression', 'satisfies_expression'):
            inner = inner.named_children[0] if inner.named_children else inner
            if inner is value: break
        pattern = d.child_by_field_name('name')
        names = self.req_root(inner, frame) if inner.type in ('member_expression', 'subscript_expression') else None
        if inner.type == 'identifier' and text(inner, f.src) in frame.req:
            names = []
        if names is None and inner.type == 'identifier' and text(inner, f.src) in frame.aliases:
            names = [frame.aliases[text(inner, f.src)]]
        if names is None: return
        ev = f.evidence(d, 'request-destructuring')
        ta = d.child_by_field_name('type')
        if not names:
            # const { body, query, params } = req
            for name, path, default, nnode in pattern_names(pattern, f.src):
                if len(path) == 1 and path[0] in REQ_LOCATIONS: frame.aliases[name] = path[0]
                elif len(path) == 2 and path[0] in REQ_LOCATIONS:
                    self.destructured(path[0], path[1], default, nnode, frame, facts, ev)
                elif path and path[0] in ('user',): facts.uses_user = True
            return
        if len(names) == 1 and names[0] in REQ_LOCATIONS:
            loc = names[0]
            if ta is not None:
                s = self.sc.ts(ta, f)
                if REQ_LOCATIONS[loc] == 'body': self.body_schema(s, facts, ev, 'ts-annotated-variable')
                else: self.location_schema(s, REQ_LOCATIONS[loc], facts, ev, 'ts-annotated-variable')
            elif value.type == 'as_expression':
                pass  # handled by cast()
            if pattern.type == 'identifier':
                if ta is None and value.type not in ('as_expression', 'satisfies_expression'):
                    frame.aliases[text(pattern, f.src)] = loc     # typed / cast variables keep their declared type
                return
            for name, path, default, nnode in pattern_names(pattern, f.src):
                if path and path[0] != '...':
                    self.destructured(loc, path[0], default, nnode, frame, facts, ev, nested=len(path) > 1, rest=path[1:])
            return

    def destructured(self, loc, name, default, nnode, frame, facts, ev, nested=False, rest=()):
        where = REQ_LOCATIONS[loc]
        schema = None
        dv = None
        keys = []
        for k in rest:
            if not isinstance(k, str) or k == '...': break
            keys.append(k)
        if where == 'body' and nested and keys and len(keys) == len(rest):
            # const { payload: { id, attrs = {} } = {} } = req.body -> payload: {id, attrs}
            leaf = {}
            if default is not None:
                v = self.ev.ev(default, frame.ctx)
                if isinstance(v, Const) and v.value is not None and not isinstance(v.value, (dict, list)):
                    leaf = {'type': 'boolean' if isinstance(v.value, bool) else 'integer' if isinstance(v.value, int) else
                            'number' if isinstance(v.value, float) else 'string', 'default': v.value}
                elif default.type == 'array': leaf = {'type': 'array'}
                elif default.type == 'object': leaf = {'type': 'object'}
            if not leaf: leaf = unknown('untyped-request-field', 'Field read from req.body; type not declared in source.')
            for k in reversed(keys[1:]): leaf = {'type': 'object', 'properties': {k: leaf}}
            self.body_field(facts, name, {'type': 'object', 'properties': {keys[0]: leaf}}, False, ev)
            return
        if default is not None:
            v = self.ev.ev(default, frame.ctx)
            if isinstance(v, Const) and v.value is not None and not isinstance(v.value, (dict, list)):
                dv = v.value
                schema = {'type': 'boolean' if isinstance(dv, bool) else 'integer' if isinstance(dv, int) else 'number' if isinstance(dv, float) else 'string'}
            elif default.type == 'array': schema = {'type': 'array'}
            elif default.type == 'object': schema = {'type': 'object'}
        if nested: schema = {'type': 'object'}
        if where == 'body':
            s = dict(schema) if schema else {}
            if dv is not None: s['default'] = dv
            self.body_field(facts, name, s, False, ev)
            return
        if where == 'header': name = name.lower()
        s = {'type': 'string'}
        if dv is not None and where == 'query':
            s = {**schema, 'default': dv} if schema and schema.get('type') != 'string' else {'type': 'string', 'default': str(dv)}
        self.add_param(facts, where, name, s, ev, 'destructured req.' + loc)

    # ---------- calls inside the handler ----------
    def call(self, n, frame, facts, *, validation_only=False):
        f = frame.file
        fn = n.child_by_field_name('function')
        if fn is None: return
        args = self.ev.args_of(n)
        method = text(fn.child_by_field_name('property') if fn.type == 'member_expression' else fn, f.src)
        if args and fn.type == 'member_expression' and method in SCHEMA_METHODS:
            if self.validation_call(fn.child_by_field_name('object'), args[0], method, n, frame, facts): return
        if method == 'validate' and len(args) >= 2 and self.req_root(args[0], frame, follow_arguments=True) is not None:
            # Joi.validate(input, schema) and its destructured equivalent.
            callee = self.ev.deref(self.ev.ev(fn, frame.ctx))
            if isinstance(callee, ExtV) and VALIDATOR_LIBS.get(callee.module) == 'joi' and callee.path[-1:] == ('validate',):
                if self.validation_call(args[1], args[0], method, n, frame, facts): return
        if validation_only:
            self.follow_validation_helper(n, fn, args, frame, facts)
            return
        if fn.type == 'member_expression':
            obj = fn.child_by_field_name('object')
            prop = text(fn.child_by_field_name('property'), f.src)
            # req.get('X') / req.header('X')
            if obj.type == 'identifier' and (text(obj, f.src) in frame.req) and prop in ('get', 'header') and args:
                h = string_value(args[0], f.src)
                if h: self.add_param(facts, 'header', h.lower(), {'type': 'string'}, f.evidence(n, 'req.get'), 'req.get')
                return
            if obj.type == 'identifier' and frame.aliases.get(text(obj, f.src)) in ('get', 'header') and args:
                h = string_value(args[0], f.src)
                if h: self.add_param(facts, 'header', h.lower(), {'type': 'string'}, f.evidence(n, 'req.get'), 'req.get')
                return
            if obj.type == 'identifier' and text(obj, f.src) in frame.req and prop == 'param' and args:
                p = string_value(args[0], f.src)
                if p: self.add_param(facts, 'query', p, {'type': 'string'}, f.evidence(n, 'req.param'), 'req.param')
                return
            if self.is_res_chain(n, frame):
                self.response_chain(n, frame, facts)
                return
        if text(fn, f.src).rsplit('.', 1)[-1] in ('pick', 'omit') and len(args) >= 2 and text(fn, f.src).rsplit('.', 1)[-1] == 'pick':
            names = self.req_root(args[0], frame) if args[0].type in ('member_expression', 'subscript_expression') else None
            keys = self.ev.ev(args[1], frame.ctx)
            if names and len(names) == 1 and names[0] in REQ_LOCATIONS and isinstance(keys, ArrV):
                where = REQ_LOCATIONS[names[0]]
                ev = f.evidence(n, 'request-pick')
                for k in keys.items:
                    if not (isinstance(k, Const) and isinstance(k.value, str)): continue
                    if where == 'body': self.body_field(facts, k.value, {}, False, ev)
                    else: self.add_param(facts, where, k.value.lower() if where == 'header' else k.value, {'type': 'string'}, ev, 'pick(req.' + names[0] + ')')
                return
        last = text(fn, f.src).rsplit('.', 1)[-1]
        if last in ('plainToInstance', 'plainToClass', 'plainToClassFromExist', 'transformAndValidate', 'transformAndValidateSync') and len(args) >= 2:
            # class-transformer: plainToInstance(Dto, req.body) (+ class-validator validate(dto)) types the body as Dto
            target = args[1]
            while target.type in ('parenthesized_expression', 'as_expression', 'non_null_expression'): target = target.named_children[0]
            names = self.req_root(target, frame) if target.type in ('member_expression', 'subscript_expression') else None
            if names and len(names) == 1 and names[0] in REQ_LOCATIONS:
                cls = self.ev.deref(self.ev.ev(args[0], frame.ctx))
                if isinstance(cls, ClassV):
                    ev = f.evidence(n, 'class-transformer-' + last)
                    schema = self.sc.class_ref(cls.node, cls.file)
                    where = REQ_LOCATIONS[names[0]]
                    if where == 'body': self.body_schema(schema, facts, ev, 'class-transformer ' + last + ' ' + cls.name)
                    else: self.location_schema(schema, where, facts, ev, 'class-transformer ' + last + ' ' + cls.name)
        if fn.type == 'identifier':
            name = text(fn, f.src)
            if name in frame.nxt:
                if args: self.error_response(args[0], frame, facts, 'next')
                return
            if name in ('validationResult',) and args:
                facts.diagnostics.append({'code': 'EXPRESS_VALIDATOR_RESULT', 'message': 'Handler checks express-validator results.'})
        # Helpers that receive `res` (sendResponse(res, 200, data)) can also validate the request.
        if frame.res and frame.depth < 3 and any(a.type == 'identifier' and text(a, f.src) in frame.res for a in args):
            self.source_helper(n, fn, args, frame, facts)
        else:
            self.follow_validation_helper(n, fn, args, frame, facts)
        if self.validation_scope(n, frame):
            self.request_header_helper(n, fn, args, frame, facts)

    def request_header_origin(self, node, frame, *, seen=None, check_writes=True):
        """A request/header argument's real owner, through lexical aliases and helper parameters."""
        if node is None: return None
        seen = set() if seen is None else seen
        key = (id(frame), node.id)
        if key in seen or len(seen) >= 24: return None
        seen = seen | {key}
        if check_writes and self.request_headers_changed(frame): return None
        src = frame.file.src
        if node.type in ('parenthesized_expression', 'as_expression', 'non_null_expression'):
            return self.request_header_origin(node.named_children[0], frame, seen=seen, check_writes=check_writes)
        if node.type in ('member_expression', 'subscript_expression'):
            origin = self.request_header_origin(node.child_by_field_name('object'), frame, seen=seen, check_writes=check_writes)
            name = (text(node.child_by_field_name('property'), src) if node.type == 'member_expression'
                    else string_value(node.child_by_field_name('index'), src) or '[computed]')
            return origin + [name] if origin is not None else None
        if node.type != 'identifier': return None
        name = text(node, src)
        binding = self.ix.lookup(frame.file, node, name)
        if binding is None: return None
        if frame.file.rel not in self._request_rebindings:
            self._request_rebindings[frame.file.rel] = self.validation_writes(frame.file, members=False)
        # Effect queries retain the possible original owner; reads still reject rebound aliases.
        if (binding.node.id, name) in self._request_rebindings[frame.file.rel] and not (
                not check_writes and getattr(frame, 'request_effects_strict', False)):
            return None
        if binding.kind == 'param' and binding.node == frame.func:
            if name in frame.req: return []
            arg = frame.subst.get(name)
            if arg is not None and arg[1] is not frame:
                return self.request_header_origin(*arg, seen=seen, check_writes=check_writes)
        if binding.kind == 'var' and binding.node.end_byte < node.start_byte:
            value = binding.node.child_by_field_name('value')
            origin = self.request_header_origin(value, frame, seen=seen, check_writes=check_writes)
            if origin is not None and all(isinstance(k, str) for k in binding.path):
                return origin + list(binding.path)
        return None

    def request_headers_changed(self, frame):
        """Request decoration is safe; header replacement or an unread request escape is not."""
        if hasattr(frame, 'headers_changed'): return frame.headers_changed
        frame.headers_changed = False
        protected = getattr(frame, 'request_protected_members', ('headers', 'get', 'header', '[computed]'))
        body = frame.func.child_by_field_name('body')
        for node in self.request_header_nodes(body):
            target = None
            if node.type in ('assignment_expression', 'augmented_assignment_expression', 'for_in_statement'):
                target = node.child_by_field_name('left')
            elif node.type == 'update_expression' or (node.type == 'unary_expression' and
                    text(node.child_by_field_name('operator'), frame.file.src) == 'delete'):
                target = node.child_by_field_name('argument')
            for member in self.request_header_targets(target):
                origin = self.request_header_origin(member, frame, check_writes=False)
                if origin and origin[0] in protected:
                    frame.headers_changed = True
            if node.type == 'call_expression':
                args = self.ev.args_of(node)
                callee = self.request_header_callee(node.child_by_field_name('function'), frame)
                receives_request = any(self.request_header_origin(arg, frame, check_writes=False) in ([], ['headers']) for arg in args)
                # A called closure can mutate its captured request even without an argument.
                # Do not assume a closure's effect is empty merely because it has no formal request parameter.
                captures_request = isinstance(callee, FuncV) and callee.file is frame.file and any(
                    child.type == 'identifier' and self.request_header_origin(child, frame, check_writes=False) in ([], ['headers'])
                    for child in self.request_header_nodes(callee.node.child_by_field_name('body')))
                if captures_request or receives_request and (frame.depth >= 3 or not isinstance(callee, FuncV) or callee.is_bound or
                        self.request_headers_changed(self.request_header_frame(callee, args, frame))):
                    frame.headers_changed = True
        return frame.headers_changed

    def request_header_nodes(self, body):
        """Own helper nodes, stopping a straight block at its unconditional return or throw."""
        stack = [body] if body is not None else []
        while stack:
            node = stack.pop()
            if node.type in FUNCTION_TYPES: continue
            yield node
            children = node.named_children
            if node.type == 'statement_block':
                for i, child in enumerate(children):
                    if child.type in ('return_statement', 'throw_statement'):
                        children = children[:i + 1]
                        break
            stack.extend(reversed(children))

    def request_header_targets(self, target):
        stack = [target] if target is not None else []
        while stack:
            node = stack.pop()
            if node.type in ('member_expression', 'subscript_expression'):
                yield node
            elif node.type in ('assignment_pattern', 'object_assignment_pattern'):
                stack.append(node.child_by_field_name('left'))
            elif node.type == 'pair_pattern':
                stack.append(node.child_by_field_name('value'))
            elif node.type in ('object_pattern', 'array_pattern', 'rest_pattern', 'parenthesized_expression'):
                stack.extend(node.named_children)

    def request_header_callee(self, fn, frame):
        from .passport_strategies import reassigned_binding
        root = fn
        while root is not None and root.type in ('member_expression', 'subscript_expression'):
            root = root.child_by_field_name('object')
        if (reassigned_binding(self.ev, fn, frame.ctx) or root is not None and root.type == 'identifier'
                and self.validation_binding_written(root, frame.file)):
            return None
        return self.ev.call_target(fn, frame.ctx)

    def request_header_frame(self, callee, args, frame):
        sub = Frame(callee.file, callee.node, Ctx(callee.file, dict(callee.env), callee.this, 1),
                    parent=frame, depth=frame.depth + 1, label='header helper')
        if hasattr(frame, 'request_protected_members'):
            sub.request_protected_members = frame.request_protected_members
        if getattr(frame, 'request_effects_strict', False):
            sub.request_effects_strict = True
        params = param_patterns(callee.node)
        for i, arg in enumerate(args):
            if self.request_header_origin(arg, frame, check_writes=False) in ([], ['headers']) and (
                    i >= len(params) or params[i][1] is None or params[i][1].type != 'identifier'):
                sub.headers_changed = True  # An unread parameter shape is not proof of no request effect.
        for i, pattern, _, _, _ in params:
            if i < len(args) and pattern is not None and pattern.type == 'identifier':
                sub.subst[text(pattern, callee.file.src)] = (args[i], frame)
        return sub

    def request_header_helper(self, n, fn, args, frame, facts):
        """Read headers only: following a request helper must not invent response or validation facts."""
        if not args or any(a.type == 'spread_element' for a in args): return
        if not any(self.request_header_origin(a, frame, check_writes=False) in ([], ['headers']) for a in args): return
        callee = self.request_header_callee(fn, frame)
        ancestor = frame
        recursive = False
        while ancestor is not None:
            recursive |= isinstance(callee, FuncV) and callee.file is ancestor.file and callee.node == ancestor.func
            ancestor = ancestor.parent
        if frame.depth >= 3 or recursive or not isinstance(callee, FuncV) or callee.is_bound:
            facts.diagnostics.append({'code': 'REQUEST_HELPER_UNRESOLVED',
                                      'message': 'Request header helper is unresolved, recursive or exceeds the source depth limit.',
                                      'line': line_of(n)})
            return
        sub = self.request_header_frame(callee, args, frame)
        body = callee.node.child_by_field_name('body')
        for node in self.request_header_nodes(body):
            if node.type in ('member_expression', 'subscript_expression'):
                parent = node.parent
                if not (parent is not None and parent.type in ('member_expression', 'subscript_expression')
                        and parent.child_by_field_name('object') == node or parent is not None
                        and parent.type == 'call_expression' and parent.child_by_field_name('function') == node):
                    origin = self.request_header_origin(node, sub)
                    if origin is not None and len(origin) == 2 and origin[0] == 'headers' and origin[1] != '[computed]':
                        self.request_read(origin, node, sub, facts)
            elif node.type == 'call_expression':
                target = node.child_by_field_name('function')
                call_args = self.ev.args_of(node)
                if target is not None and target.type == 'member_expression' and call_args:
                    origin = self.request_header_origin(target.child_by_field_name('object'), sub)
                    method = text(target.child_by_field_name('property'), sub.file.src)
                    name = string_value(call_args[0], sub.file.src)
                    if origin == [] and method in ('get', 'header') and name:
                        self.add_param(facts, 'header', name.lower(), {'type': 'string'}, sub.file.evidence(node, 'req.get'), 'req.get')
                self.request_header_helper(node, target, call_args, sub, facts)

    def follow_validation_helper(self, n, fn, args, frame, facts):
        if frame.depth < 3 and any(self.req_root(a, frame, follow_arguments=True) in (['body'], ['query']) for a in args) and self.validation_scope(n, frame):
            self.source_helper(n, fn, args, frame, facts, validation_only=True)

    def validation_scope(self, node, frame):
        if frame.validation_detached: return False
        while node is not None and node != frame.func:
            if node.type in FUNCTION_TYPES: return False
            node = node.parent
        return True

    def validation_call(self, obj, target, method, n, frame, facts):
        while target.type in ('parenthesized_expression', 'as_expression'):
            target = target.named_children[0]
        names = self.req_root(target, frame, follow_arguments=True)
        whole_req = names == []
        if target.type == 'object':
            names = None
            for c in target.named_children:
                if c.type == 'spread_element' and c.named_children:
                    names = self.req_root(c.named_children[0], frame)
        if names is None or not self.validation_scope(n, frame): return False
        obj, schema_frame = self.validation_schema_argument(obj, frame)
        if obj is None: return False
        val = self.ev.ev(obj, schema_frame.ctx)
        lib = self.sc.library_of(val) if isinstance(val, CallV) else None
        if lib not in VALIDATION_METHODS and obj.type in ('call_expression', 'member_expression'):
            val = CallV(obj, schema_frame.file, schema_frame.ctx, None)
            lib = self.sc.library_of(val)
        if method not in VALIDATION_METHODS.get(lib, ()): return False
        if frame.depth:
            root, _, _, _ = self.sc.chain(val.node, val.ctx)
            if not isinstance(root, ExtV) or VALIDATOR_LIBS.get(root.module) != lib: return False
        where = REQ_LOCATIONS.get(names[0]) if names else None
        if not whole_req and where is None: return False
        schema = self.sc.strip_required_markers(copy.deepcopy(self.sc.chain_schema(val.node, val.ctx, direction='input')))
        origin = 'validation-' + lib
        ev = frame.file.evidence(n, origin)
        facts.validation_origins.add(origin)
        if whole_req:
            self.segmented(schema, facts, ev, origin)
        elif where == 'body':
            self.body_schema(schema, facts, ev, origin)
        else:
            self.location_schema(schema, where, facts, ev, origin)
        return True

    def validation_schema_argument(self, node, frame):
        seen = set()
        while True:
            while node.type in ('parenthesized_expression', 'non_null_expression'):
                node = node.named_children[0]
            if node.type != 'identifier': break
            if self.validation_binding_written(node, frame.file): return None, frame
            if not self.own_param(node, frame): break
            name = text(node, frame.file.src)
            key = (id(frame), name)
            if key in seen:
                return None, frame
            seen.add(key)
            arg = frame.subst.get(name)
            if arg is None: break
            node, frame = arg
        return node, frame

    def parsed_receiver(self, node, frame):
        node, frame = self.validation_schema_argument(node, frame)
        if node is None: return None
        value = self.ev.ev(node, frame.ctx)
        if not isinstance(value, CallV): return None
        # The evaluator follows source factories. Their returned value can still be wrapped in a Promise.
        seen = set()
        while node is not None and node.id not in seen:
            seen.add(node.id)
            if node.type == 'identifier':
                if self.validation_binding_written(node, frame.file): return None
                binding = self.ix.lookup(frame.file, node, text(node, frame.file.src))
                if binding is None or binding.kind != 'var' or binding.path: break
                node = binding.node.child_by_field_name('value')
            elif node.type == 'call_expression':
                fn = node.child_by_field_name('function')
                if isinstance(self.ev.deref(self.ev.ev(fn, frame.ctx)), FuncV): return None
                node = fn
            elif node.type in ('member_expression', 'subscript_expression'):
                node = node.child_by_field_name('object')
            elif node.type in ('parenthesized_expression', 'non_null_expression', 'as_expression'):
                node = node.named_children[0]
            else:
                break
        return value

    def segmented(self, schema, facts, ev, origin):
        """{body: ..., query: ..., params: ...} validation schemas (zod / Joi request-segment objects)."""
        s = self.sc.deref(schema)
        props = s.get('properties') or {}
        found = False
        for key, where in (('body', 'body'), ('query', 'query'), ('params', 'path'), ('headers', 'header'), ('cookies', 'cookie')):
            if key in props:
                found = True
                if where == 'body': self.body_schema(props[key], facts, ev, origin)
                else: self.location_schema(props[key], where, facts, ev, origin)
        if not found and props:
            self.body_schema(schema, facts, ev, origin)
        return found

    # ---------- responses ----------
    def is_res_chain(self, n, frame):
        cur = n
        while cur is not None and cur.type in ('call_expression', 'member_expression'):
            cur = cur.child_by_field_name('function') if cur.type == 'call_expression' else cur.child_by_field_name('object')
        return cur is not None and cur.type == 'identifier' and text(cur, frame.file.src) in frame.res and \
            not (n.parent is not None and n.parent.type == 'member_expression') and self.own_param(cur, frame)

    def own_param(self, ident, frame):
        """The identifier is the frame function's own parameter (not a shadowing callback parameter such as
        `fetch(u).then(res => res.json())`)."""
        if frame.func is None: return True
        b = self.ix.lookup(frame.file, ident, text(ident, frame.file.src))
        return b is not None and b.kind == 'param' and b.node == frame.func

    def chain_calls(self, n, src):
        calls = []
        cur = n
        while cur is not None and cur.type == 'call_expression':
            fn = cur.child_by_field_name('function')
            if fn is None or fn.type != 'member_expression': break
            calls.insert(0, (text(fn.child_by_field_name('property'), src), self.ev.args_of(cur), cur))
            cur = fn.child_by_field_name('object')
        return calls

    def status_value(self, node, frame, depth=0):
        """Status code expression -> int | None."""
        if node is None or depth > 4: return None
        f = frame.file
        if node.type == 'identifier' and text(node, f.src) in frame.subst:
            sn, sf = frame.subst[text(node, f.src)]
            return self.status_value(sn, sf, depth + 1)
        if node.type == 'number':
            try: return int(text(node, f.src))
            except ValueError: return None
        if node.type == 'identifier':
            b = self.ix.lookup(f, node, text(node, f.src))
            if b is not None and b.kind == 'var' and not b.path and b.file is f:
                value = b.node.child_by_field_name('value')
                if value is not None and depth < 4:
                    st = self.status_value(value, frame, depth + 1)
                    if st: return st
        if node.type in ('member_expression',):
            name = text(node.child_by_field_name('property'), f.src)
            st = status_from_name(name)
            if st: return st
        if node.type == 'subscript_expression':
            idx = string_value(node.child_by_field_name('index'), f.src)
            if idx: return status_from_name(idx)
        if node.type == 'binary_expression':
            return self.status_value(node.child_by_field_name('right'), frame, depth + 1) if \
                self.status_value(node.child_by_field_name('left'), frame, depth + 1) is None else \
                self.status_value(node.child_by_field_name('left'), frame, depth + 1)
        v = self.ev.ev(node, frame.ctx)
        if isinstance(v, Const) and isinstance(v.value, int) and 100 <= v.value <= 599: return v.value
        if isinstance(v, ExtV) and v.path:
            return status_from_name(v.path[-1])
        return None

    def response_chain(self, n, frame, facts):
        f = frame.file
        seen = facts.__dict__.setdefault('seen_res', set())
        if (f.rel, n.id) in seen: return
        seen.add((f.rel, n.id))
        override = frame.__dict__.get('media_override')
        calls = self.chain_calls(n, f.src)
        status, media, schema, origin, body_seen = None, None, None, None, False
        ev = f.evidence(n, 'response-write')
        extra = {}
        for name, args, node in calls:
            if name == 'status' and args:
                st = self.status_value(args[0], frame)
                if st is None:
                    status = 'dynamic'
                    extra['status_expression'] = text(args[0], f.src)[:80]
                else:
                    status = st
            elif name == 'sendStatus' and args:
                status = self.status_value(args[0], frame) or 'dynamic'
                media, schema, body_seen, origin = None, None, True, 'res.sendStatus'
            elif name in ('json', 'jsonp'):
                body_seen = True
                origin = 'res.' + name
                media = 'application/json'
                schema = self.infer(args[0], frame) if args else None
                if not args: media = None
            elif name == 'send':
                body_seen = True
                origin = 'res.send'
                if not args:
                    media, schema = None, None
                else:
                    inner = self.stringified(args[0], f)
                    schema = self.infer(inner or args[0], frame)
                    media = 'application/json' if inner is not None else self.send_media(args[0], schema)
            elif name in ('type', 'contentType') and args:
                mt = string_value(args[0], f.src)
                if mt:
                    media = SHORT_MEDIA.get(mt, mt if '/' in mt else None)
                    extra['content_type'] = media
            elif name in ('set', 'header', 'setHeader') and len(args) >= 2 and (string_value(args[0], f.src) or '').lower() == 'content-type':
                extra['content_type'] = string_value(args[1], f.src)
            elif name in ('set', 'header') and len(args) == 1 and args[0].type == 'object':
                m = re.search(r'''['"]?content-type['"]?\s*:\s*['"]([^'"]+)['"]''', text(args[0], f.src), re.I)
                if m: extra['content_type'] = m.group(1)
            elif name == 'writeHead' and args:
                st = self.status_value(args[0], frame)
                if st: frame.__dict__['head_status'] = st
                m = re.search(r'''['"]?content-type['"]?\s*:\s*['"]([^'"]+)['"]''', text(args[-1], f.src), re.I) if len(args) > 1 else None
                if m: extra['content_type'] = m.group(1)
            elif name == 'end':
                body_seen = True
                origin = origin or 'res.end'
                if args:
                    schema = self.infer(self.stringified(args[0], f) or args[0], frame)
                    media = extra.get('content_type') or frame.__dict__.get('content_type') or \
                        ('application/json' if self.stringified(args[0], f) is not None else self.send_media(args[0], schema))
            elif name == 'redirect':
                body_seen = True
                origin = 'res.redirect'
                st = None
                if len(args) >= 2: st = self.status_value(args[0], frame)
                status = st or (status if isinstance(status, int) else 302)
                media, schema = None, None
                loc = string_value(args[-1], f.src) if args else None
                if loc: extra['location'] = loc
            elif name == 'render':
                body_seen = True
                origin = 'res.render'
                media, schema = 'text/html', {'type': 'string', 'description': 'Server-rendered view' + (
                    ' `' + string_value(args[0], f.src) + '`' if args and string_value(args[0], f.src) else '') + '.'}
            elif name in ('download', 'sendFile', 'sendfile'):
                body_seen = True
                origin = 'res.' + name
                media, schema = 'application/octet-stream', {'type': 'string', 'format': 'binary'}
            elif name == 'attachment':
                extra['attachment'] = True
            elif name in ('write',):
                body_seen = True
                origin = 'res.write'
                media = extra.get('content_type') or 'application/octet-stream'
                schema = {'type': 'string'}
            elif name == 'format':
                o = args[0] if args and args[0].type == 'object' else None
                for c in (o.named_children if o is not None else []):
                    if c.type not in ('pair', 'method_definition'): continue
                    key = c.child_by_field_name('key') if c.type == 'pair' else c.child_by_field_name('name')
                    k = string_value(key, f.src) if key.type == 'string' else text(key, f.src)
                    mt = {'json': 'application/json', 'html': 'text/html', 'text': 'text/plain', 'default': 'application/json',
                          'xml': 'application/xml', 'csv': 'text/csv'}.get(k, k if '/' in k else None)
                    fnode = c.child_by_field_name('value') if c.type == 'pair' else c
                    if mt is None or fnode is None or fnode.type not in ('arrow_function', 'function_expression', 'method_definition'): continue
                    before = len(facts.responses)
                    sub = Frame(frame.file, frame.func, frame.ctx, frame.subst, frame.req, frame.res, frame.nxt, frame.aliases, frame.parent, frame.depth, frame.label)
                    sub.media_override = mt
                    if self.response_evidence:
                        sub.response_root = fnode
                        sub.response_call_site = (n, frame)
                    body = fnode.child_by_field_name('body')
                    if body is not None: self.walk(body, sub, facts)
                    if len(facts.responses) == before:
                        self.add_response(facts, status if isinstance(status, int) else 200, mt, {}, ev, 'res.format ' + k, {}, node=n, frame=frame)
                return
            elif name == 'pipe' or name == 'stream':
                body_seen = True
        if not body_seen and extra.get('content_type'):
            # res.type('text/csv'); / res.set('Content-Type', ...); as its own statement: applies to the body sent later
            frame.__dict__['content_type'] = extra['content_type']
        if calls and calls[0][0] in ('cookie', 'clearCookie', 'set', 'header', 'setHeader', 'append', 'location', 'vary', 'links', 'locals', 'on', 'once', 'getHeader', 'removeHeader', 'writeHead'):
            if calls[0][0] == 'writeHead' and calls[0][1]:
                st = self.status_value(calls[0][1][0], frame)
                if st and not body_seen: self.add_response(facts, st, None, None, ev, 'res.writeHead', {'placeholder': True}, node=n, frame=frame)
            if not body_seen: return
        if not body_seen:
            if status is not None and calls and calls[-1][0] == 'status':
                # res.status(x) as a statement: the body follows elsewhere
                facts.diagnostics.append({'code': 'RESPONSE_STATUS_ONLY', 'message': 'res.status(...) set without a body in the same expression.', 'line': line_of(n)})
                if isinstance(status, int): self.add_response(facts, status, None, None, ev, 'res.status', {}, node=n, frame=frame)
            return
        if override and media is not None: media = override
        ctype = extra.get('content_type') or frame.__dict__.get('content_type')
        if media == 'text/html' and ctype:
            media = ctype
        if ctype and origin in ('res.send', 'res.end', 'res.write') and media is not None and '/' in str(ctype):
            media = ctype
        if extra.get('attachment') and media in ('text/html', None) and schema:
            media = 'application/octet-stream'
        st = status if status is not None else frame.__dict__.get('head_status', 200)
        if st == 'dynamic':
            facts.diagnostics.append({'code': 'DYNAMIC_STATUS', 'message': 'Status code expression not statically known: ' + extra.get('status_expression', ''), 'line': line_of(n)})
            st = 'default'
        if schema is not None and schema.get('x-sade-void'): schema, media = None, None
        if schema is not None and media == 'application/json':
            schema = self.mongoose_serialization.serialize(schema)
        self.add_response(facts, st, media, schema, ev, origin, extra, node=n, frame=frame)

    def stringified(self, node, f):
        """`JSON.stringify(x)` -> x (the body is x serialised as JSON)."""
        if node is not None and node.type == 'call_expression' and text(node.child_by_field_name('function'), f.src).replace(' ', '') == 'JSON.stringify':
            args = self.ev.args_of(node)
            return args[0] if args else None
        return None

    def send_media(self, node, schema):
        t = node.type
        if t in ('string', 'template_string'): return 'text/html'
        st = (schema or {}).get('type')
        if st in ('object', 'array') or (schema or {}).get('$ref') or (schema or {}).get('properties'): return 'application/json'
        if st == 'string':
            return 'application/octet-stream' if schema.get('format') == 'binary' else 'text/html'
        if st in ('integer', 'number', 'boolean'): return 'application/json'
        return 'application/json'

    def add_response(self, facts, status, media, schema, ev, origin, extra, reachability=None, *, node=None, frame=None):
        item = {'status': str(status), 'media_type': media if schema is not None or media else None, 'schema': schema if media else None,
                'evidence': [ev], 'origin': origin}
        if extra.get('placeholder'): item['placeholder'] = True
        elif media is not None:
            # res.writeHead(200, ...) followed by res.end(body): one response, the body write replaces the bodiless head
            facts.responses[:] = [r for r in facts.responses if not (r.get('placeholder') and r['status'] == str(status))]
        if reachability: item['reachability'] = reachability
        for k in ('location',):
            if extra.get(k): item[k] = extra[k]
        if self.response_evidence:
            from .express_responses import annotate
            annotate(item, node, frame)
        facts.responses.append(item)

    def source_helper(self, n, fn, args, frame, facts, *, validation_only=False):
        """Analyse a source helper with its actual arguments bound to its parameters."""
        f = frame.file
        has_spread = any(a.type == 'spread_element' for a in args)
        if validation_only and has_spread: return
        callee = self.ev.ev(fn, frame.ctx)
        callee = self.ev.deref(callee)
        if not isinstance(callee, FuncV):
            if isinstance(callee, MemberV) and isinstance(callee.base, InstV) and isinstance(callee.base.cls, ClassV):
                callee = self.ev.inst_member(callee.base, callee.prop, None)
            if not isinstance(callee, FuncV):
                if not validation_only:
                    facts.diagnostics.append({'code': 'RESPONSE_HELPER_UNRESOLVED', 'message': 'res is passed to `' + text(fn, f.src)[:60] + '`, which is not resolvable from source.', 'line': line_of(n)})
                return
        if validation_only:
            if callee.is_bound: return
            ancestor = frame
            while ancestor is not None:
                if callee.file is ancestor.file and callee.node == ancestor.func: return
                ancestor = ancestor.parent
        sub = Frame(callee.file, callee.node, Ctx(callee.file, dict(callee.env), callee.this, 1), parent=frame, depth=frame.depth + 1,
                    label='helper ' + (callee.name or ''))
        sub.validation_detached = has_spread or callee.is_bound or not self.validation_scope(n, frame)
        if self.response_evidence and not validation_only:
            sub.response_call_site = (n, frame)
        for i, pattern, tnode, default, decs in param_patterns(callee.node):
            if pattern is None or pattern.type != 'identifier': continue
            pname = text(pattern, callee.file.src)
            if i < len(args):
                a = args[i]
                if a.type == 'identifier' and text(a, f.src) in frame.res: sub.res.add(pname)
                elif a.type == 'identifier' and text(a, f.src) in frame.req: sub.req.add(pname)
                elif a.type == 'identifier' and text(a, f.src) in frame.nxt: sub.nxt.add(pname)
                else: sub.subst[pname] = (a, frame)
            elif default is not None:
                sub.subst[pname] = (default, sub)
        # `this` fields of response objects (new ApiResponse(data).send(res))
        if fn.type == 'member_expression':
            obj = fn.child_by_field_name('object')
            if obj is not None and obj.type == 'new_expression':
                inst = self.ev.ev(obj, frame.ctx)
                if isinstance(inst, InstV): sub.ctx = Ctx(callee.file, dict(callee.env), inst, 1); sub.instance_args = (obj, frame)
        before = len(facts.responses)
        body = callee.node.child_by_field_name('body')
        if body is not None:
            self.walk(body, sub, facts, validation_only=validation_only)
        for r in facts.responses[before:]:
            r['origin'] = r['origin'] + ' via ' + (callee.name or text(fn, f.src)[:40])

    def validation_bindings(self, node, file, *, follow_aliases):
        """Follow simple identifier aliases within the same file, retaining lexical scope."""
        seen = set()
        while node is not None and node.type in ('identifier', 'shorthand_property_identifier', 'shorthand_property_identifier_pattern'):
            name = text(node, file.src)
            binding = self.ix.lookup(file, node, name)
            if binding is None: break
            key = (binding.node.id, name)
            if key in seen: break
            seen.add(key)
            yield key
            if not follow_aliases or binding.kind != 'var' or binding.path: break
            node = binding.node.child_by_field_name('value')

    def member_path(self, node, file):
        path = []
        while node is not None and node.type in ('member_expression', 'subscript_expression'):
            path.append(text(node.child_by_field_name('property'), file.src) if node.type == 'member_expression'
                        else string_value(node.child_by_field_name('index'), file.src))
            node = node.child_by_field_name('object')
        return node, tuple(reversed(path))

    def member_write_matches(self, written, read):
        return len(written) <= len(read) and all(a is None or b is None or a == b for a, b in zip(written, read))

    def validation_binding_written(self, node, file, *, member_path=None, follow_aliases=True):
        cache_key = file.rel if member_path is None else (file.rel, member_path)
        if cache_key not in self._validation_writes:
            self._validation_writes[cache_key] = self.validation_writes(file, member_path=member_path)
        return any(key in self._validation_writes[cache_key]
                   for key in self.validation_bindings(node, file, follow_aliases=follow_aliases))

    def validation_writes(self, file, *, members=True, member_path=None):
        """Index writes by lexical binding, including assignments to a schema's parse method."""
        names = set()
        stack = [file.root]
        while stack:
            node = stack.pop()
            target = None
            if node.type in ('assignment_expression', 'augmented_assignment_expression', 'for_in_statement'):
                target = node.child_by_field_name('left')
            elif node.type == 'update_expression' or (node.type == 'unary_expression' and
                    text(node.child_by_field_name('operator'), file.src) == 'delete'):
                target = node.child_by_field_name('argument')
            if target is not None:
                through_member = target.type in ('member_expression', 'subscript_expression')
                if through_member and not members:
                    stack.extend(node.named_children)
                    continue
                if through_member and member_path is not None:
                    _, written = self.member_path(target, file)
                    if not self.member_write_matches(written, member_path):
                        stack.extend(node.named_children)
                        continue
                pending = [target]
                while pending:
                    target = pending.pop()
                    if target is None: continue
                    if target.type in ('member_expression', 'subscript_expression'):
                        if not members: continue
                        pending.append(target.child_by_field_name('object'))
                    elif target.type in ('assignment_pattern', 'object_assignment_pattern'):
                        pending.append(target.child_by_field_name('left'))
                    elif target.type == 'pair_pattern':
                        pending.append(target.child_by_field_name('value'))
                    elif target.type in ('object_pattern', 'array_pattern', 'rest_pattern', 'parenthesized_expression'):
                        pending.extend(target.named_children)
                    elif target.type in ('identifier', 'shorthand_property_identifier_pattern'):
                        names.update(self.validation_bindings(target, file, follow_aliases=through_member))
            stack.extend(node.named_children)
        return names

    def source_call_effects(self, call, fn, frame):
        binding, path = self.member_path(fn, frame.file)
        if not path:
            return False
        keys = set(self.validation_bindings(binding, frame.file, follow_aliases=True))
        body = frame.func.child_by_field_name('body') if frame.func is not None else frame.file.root
        for node in self.request_header_nodes(body):
            if node.type != 'call_expression' or node.end_byte > call.start_byte:
                continue
            args = self.ev.args_of(node)
            target = node.child_by_field_name('function')
            native_assign = (text(target, frame.file.src) == 'Object.assign'
                             and self.ix.lookup(frame.file, target, 'Object') is None)
            for index, arg in enumerate(args):
                root, argument_path = self.member_path(arg, frame.file)
                if not keys.intersection(self.validation_bindings(root, frame.file, follow_aliases=True)):
                    continue
                if not self.member_write_matches(argument_path, path):
                    continue
                if native_assign and index == 0:
                    changed = set()
                    for source in args[1:]:
                        if source.type != 'object' or any(c.type not in ('pair', 'shorthand_property_identifier', 'comment')
                                                          for c in source.named_children):
                            return True
                        value = self.ev.deref(self.ev.ev(source, frame.ctx))
                        properties = self.ev.object_keys(value)
                        if not isinstance(value, ObjV) or not value.complete or properties is None:
                            return True
                        changed.update(properties)
                    if not any(self.member_write_matches((*argument_path, name), path) for name in changed):
                        continue
                return True
        return False

    # ---------- errors ----------
    def error_response(self, node, frame, facts, how):
        f = frame.file
        ev = f.evidence(node, 'error-' + how)
        st, label = self.error_status(node, frame)
        if st is None: return
        if st == 'generic':
            facts.responses.append({'status': '500', 'media_type': None, 'schema': None, 'evidence': [ev],
                                    'origin': label + ' (' + how + '; default error handler status)', 'reachability': 'possible', 'error': True})
            if self.response_evidence:
                from .express_responses import annotate
                annotate(facts.responses[-1], node, frame)
            return
        facts.responses.append({'status': str(st), 'media_type': None, 'schema': None, 'evidence': [ev], 'origin': label + ' (' + how + ')', 'error': True})
        if self.response_evidence:
            from .express_responses import annotate
            annotate(facts.responses[-1], node, frame)

    def error_status(self, node, frame, depth=0):
        f = frame.file
        while node.type in ('await_expression', 'parenthesized_expression'):
            node = node.named_children[0]
        if depth > 4: return None, ''
        if node.type == 'identifier':
            v = self.ev.ev(node, frame.ctx)
            b = self.ix.lookup(f, node, text(node, f.src))
            if b is not None and b.kind == 'var' and b.node.child_by_field_name('value') is not None and not b.path:
                return self.error_status(b.node.child_by_field_name('value'), frame, depth + 1)
            return None, ''
        if node.type in ('new_expression', 'call_expression'):
            fn = node.child_by_field_name('constructor') if node.type == 'new_expression' else node.child_by_field_name('function')
            args = self.ev.args_of(node)
            if fn is None: return None, ''
            ftext = text(fn, f.src)
            last = ftext.rsplit('.', 1)[-1]
            callee = self.ev.deref(self.ev.ev(fn, frame.ctx))
            # http-errors / boom
            if isinstance(callee, ExtV) and callee.module in ('http-errors', 'createError', 'create-http-error'):
                if callee.path:
                    st = error_class_status(callee.path[-1]) or status_from_name(callee.path[-1])
                    return (st, 'http-errors ' + callee.path[-1]) if st else (None, '')
                st = self.status_value(args[0], frame) if args else None
                return (st, 'http-errors createError') if st else ('generic', 'createError')
            if isinstance(callee, ExtV) and callee.module in ('@hapi/boom', 'boom') and callee.path:
                st = BOOM.get(callee.path[-1])
                return (st, 'boom ' + callee.path[-1]) if st else (None, '')
            if isinstance(callee, ClassV):
                st = self.class_error_status(callee, args, frame, depth)
                if st: return st, 'error class ' + callee.name
                st = error_class_status(callee.name)
                if st: return st, 'error class name ' + callee.name
                return 'generic', 'error class ' + callee.name
            if isinstance(callee, FuncV) and depth < 3 and node.type == 'call_expression':
                # factory: ApiError.notFound(...) / errors.notFound()
                body = callee.node.child_by_field_name('body')
                ret = self.return_exprs(callee.node)
                for r in ret:
                    if r.type in ('new_expression', 'call_expression'):
                        sub = Frame(callee.file, callee.node, Ctx(callee.file, dict(callee.env), callee.this, 1))
                        for i, pattern, *_ in param_patterns(callee.node):
                            if pattern is not None and pattern.type == 'identifier' and i < len(args):
                                sub.subst[text(pattern, callee.file.src)] = (args[i], frame)
                        st, label = self.error_status(r, sub, depth + 1)
                        if st: return st, label + ' via ' + (callee.name or last)
                st = error_class_status(last) or status_from_name(last)
                if st: return st, 'error factory ' + last
                return None, ''
            if last in NEST_EXCEPTIONS: return NEST_EXCEPTIONS[last], last
            if last == 'HttpException' and len(args) >= 2:
                st = self.status_value(args[1], frame)
                return (st, 'HttpException') if st else (None, '')
            if last in ('Error', 'TypeError', 'RangeError') and node.type == 'new_expression':
                return 'generic', 'Error'
            st = error_class_status(last)
            if st and (isinstance(callee, ExtV) or isinstance(callee, MemberV)): return st, 'error ' + last
            if isinstance(callee, ExtV) and re.search(r'Error|Exception', last) and args:
                st = self.status_value(args[0], frame) or (self.status_value(args[1], frame) if len(args) > 1 else None)
                if st: return st, last
            return None, ''
        if node.type == 'object':
            o = self.ev.ev(node, frame.ctx)
            if isinstance(o, ObjV):
                for k in ('status', 'statusCode', 'code', 'httpStatus'):
                    if k in o.props and hasattr(o.props[k], 'type'):
                        st = self.status_value(o.props[k], frame)
                        if st and 100 <= st <= 599: return st, 'error object {' + k + '}'
        return None, ''

    def return_exprs(self, fn):
        body = fn.child_by_field_name('body')
        if body is None: return []
        if body.type != 'statement_block': return [body]
        out, stack = [], [body]
        while stack:
            n = stack.pop()
            if n.type in FUNCTION_TYPES and n != fn: continue
            if n.type == 'return_statement' and n.named_children: out.append(n.named_children[0])
            stack.extend(n.named_children)
        return out

    def class_error_status(self, cls, args, frame, depth):
        """Status of `new XError(args)`: field initialisers, this.status(Code) = ..., super(...) chains."""
        if depth > 5: return None
        src = cls.file.src
        ctor = self.ev.constructor(cls)
        params = {}
        if ctor is not None:
            for i, pattern, *_ in param_patterns(ctor):
                if pattern is not None and pattern.type == 'identifier': params[text(pattern, src)] = i
                elif pattern is not None and pattern.type == 'assignment_pattern':
                    left = pattern.child_by_field_name('left')
                    params[text(left, src)] = i
        def resolve(expr):
            if expr is None: return None
            if expr.type == 'identifier' and text(expr, src) in params:
                i = params[text(expr, src)]
                if i < len(args): return self.status_value(args[i], frame)
                # default parameter value
                for j, pattern, _, default, _ in param_patterns(ctor):
                    if j == i:
                        dflt = default if default is not None else (pattern.child_by_field_name('right') if pattern is not None and pattern.type == 'assignment_pattern' else None)
                        if dflt is not None: return self.status_value(dflt, Frame(cls.file, ctor, Ctx(cls.file, {})))
                return None
            return self.status_value(expr, Frame(cls.file, ctor or cls.node, Ctx(cls.file, {})))
        for m in self.ev.class_body_members(cls):
            if m.type in ('public_field_definition', 'field_definition'):
                name = self.ev.member_name(m, src)
                if name in ('status', 'statusCode', 'httpStatus', 'httpCode', 'code', 'status_code'):
                    st = resolve(m.child_by_field_name('value'))
                    if st and 100 <= st <= 599: return st
            elif m.type == 'method_definition' and any(c.type == 'get' for c in m.children) and \
                    self.ev.member_name(m, src) in ('status', 'statusCode', 'httpStatus', 'httpCode', 'status_code'):
                # `get status() { return 422; }`: the getter, not the class name, gives the status
                for r in self.return_exprs(m):
                    st = self.status_value(r, Frame(cls.file, m, Ctx(cls.file, {})))
                    if st and 100 <= st <= 599: return st
        if ctor is not None:
            body = ctor.child_by_field_name('body')
            stack = [body] if body is not None else []
            while stack:
                n = stack.pop()
                if n.type == 'assignment_expression':
                    left = text(n.child_by_field_name('left'), src).replace(' ', '')
                    if left in ('this.status', 'this.statusCode', 'this.httpStatus', 'this.httpCode', 'this.code', 'this.status_code'):
                        st = resolve(n.child_by_field_name('right'))
                        if st and 100 <= st <= 599: return st
                if n.type == 'call_expression' and n.child_by_field_name('function') is not None and n.child_by_field_name('function').type == 'super':
                    sargs = self.ev.args_of(n)
                    sup = self.ev.superclass(cls)
                    mapped = []
                    sub = Frame(cls.file, ctor, Ctx(cls.file, {}))
                    for a in sargs:
                        if a.type == 'identifier' and text(a, src) in params and params[text(a, src)] < len(args):
                            mapped.append((args[params[text(a, src)]], frame))
                        else:
                            mapped.append((a, sub))
                    if isinstance(sup, ClassV):
                        st = self.class_error_status_mapped(sup, mapped, depth + 1)
                        if st: return st
                    elif isinstance(sup, ExtV) and sup.path and sup.path[-1] == 'HttpException' and len(mapped) >= 2:
                        st = self.status_value(mapped[1][0], mapped[1][1])
                        if st: return st
                    elif isinstance(sup, ExtV) and sup.path and sup.path[-1] in NEST_EXCEPTIONS:
                        return NEST_EXCEPTIONS[sup.path[-1]]
                    for a, fr in mapped:
                        st = self.status_value(a, fr)
                        if st and 400 <= st <= 599: return st
                if n.type in FUNCTION_TYPES and n != ctor: continue
                stack.extend(n.named_children)
        sup = self.ev.superclass(cls)
        if isinstance(sup, ClassV) and ctor is None:
            return self.class_error_status(sup, args, frame, depth + 1)
        if isinstance(sup, ExtV) and sup.path and sup.path[-1] in NEST_EXCEPTIONS:
            return NEST_EXCEPTIONS[sup.path[-1]]
        if isinstance(sup, ExtV) and sup.path and sup.path[-1] == 'HttpException' and ctor is None and len(args) >= 2:
            return self.status_value(args[1], frame)
        return None

    def class_error_status_mapped(self, cls, mapped, depth):
        # evaluate with argument nodes coming from different frames
        args = [a for a, _ in mapped]
        frames = [fr for _, fr in mapped]
        fr = frames[0] if frames else Frame(cls.file, cls.node, Ctx(cls.file, {}))
        if len(set(id(x) for x in frames)) > 1:
            # statuses usually are literals or constants, which evaluate in any frame
            pass
        return self.class_error_status(cls, args, fr, depth)

    # ---------- value shapes ----------
    def infer(self, node, frame, depth=0, *, awaited=False):
        """Schema of the value an expression produces (response bodies)."""
        if node is None: return None
        if depth > 8: return unknown('inference-depth-limit')
        f = frame.file
        src = f.src
        t = node.type
        if t in ('parenthesized_expression', 'await_expression', 'non_null_expression'):
            return self.infer(node.named_children[0] if node.named_children else None, frame, depth + 1, awaited=awaited or t == 'await_expression')
        if t in ('as_expression', 'satisfies_expression'):
            target = node.named_children[-1]
            if len(node.named_children) == 1 or text(target, src) in ('any', 'unknown', 'const') or t == 'satisfies_expression':
                return self.infer(node.named_children[0], frame, depth + 1, awaited=awaited)
            return self.response_type(target, f, awaited)
        if t == 'type_assertion':
            return self.response_type(node.named_children[0], f, awaited)
        if t in ('string', 'template_string'): return {'type': 'string'}
        if t == 'number':
            return {'type': 'integer'} if re.fullmatch(r'-?\d+', text(node, src)) else {'type': 'number'}
        if t in ('true', 'false'): return {'type': 'boolean'}
        if t in ('null',): return {'type': 'null'}
        if t == 'undefined': return {'x-sade-void': True}
        if t == 'object': return self.infer_object(node, frame, depth)
        if t == 'array':
            items = [self.infer(c.named_children[0] if c.type == 'spread_element' and c.named_children else c, frame, depth + 1) for c in node.named_children if c.type != 'comment']
            items = [i.get('items', {}) if c.type == 'spread_element' and isinstance(i, dict) else i for i, c in zip(items, [c for c in node.named_children if c.type != 'comment'])]
            uniq = []
            for i in items:
                if i and i not in uniq: uniq.append(i)
            return {'type': 'array', 'items': uniq[0] if len(uniq) == 1 else ({'anyOf': uniq} if uniq else {})}
        if t == 'ternary_expression':
            return self.union([self.infer(node.child_by_field_name('consequence'), frame, depth + 1, awaited=awaited),
                               self.infer(node.child_by_field_name('alternative'), frame, depth + 1, awaited=awaited)])
        if t == 'binary_expression':
            op = text(node.child_by_field_name('operator'), src)
            if op in ('||', '??'):
                left = self.infer(node.child_by_field_name('left'), frame, depth + 1)
                right = self.infer(node.child_by_field_name('right'), frame, depth + 1)
                if left and not left.get('x-sade-unknown'): return left if not right or right == left or right.get('type') == 'null' else self.union([left, right])
                return right
            if op == '&&': return self.infer(node.child_by_field_name('right'), frame, depth + 1)
            if op in ('==', '===', '!=', '!==', '<', '>', '<=', '>=', 'instanceof', 'in'): return {'type': 'boolean'}
            if op == '+':
                l = self.infer(node.child_by_field_name('left'), frame, depth + 1)
                r = self.infer(node.child_by_field_name('right'), frame, depth + 1)
                if 'string' in (l or {}).get('type', '') or 'string' in (r or {}).get('type', ''): return {'type': 'string'}
            return {'type': 'number'}
        if t == 'unary_expression':
            op = text(node, src)[:1]
            if op == '!': return {'type': 'boolean'}
            if text(node, src).startswith('typeof'): return {'type': 'string'}
            return {'type': 'number'}
        if t == 'identifier' or t == 'shorthand_property_identifier':
            return self.infer_identifier(node, frame, depth, awaited=awaited)
        if t == 'member_expression':
            return self.infer_member(node, frame, depth)
        if t == 'subscript_expression':
            if self.req_root(node, frame) is not None: return self.infer_member(node, frame, depth)
            base = self.sc.deref(self.infer(node.child_by_field_name('object'), frame, depth + 1) or {})
            idx = node.child_by_field_name('index')
            k = string_value(idx, src)
            if k and k in (base.get('properties') or {}): return base['properties'][k]
            if base.get('type') == 'array': return base.get('items') or {}
            if base.get('prefixItems') and idx.type == 'number':
                try: return base['prefixItems'][int(text(idx, src))]
                except (ValueError, IndexError): pass
            return unknown('computed-member')
        if t in ('call_expression',):
            return self.infer_call(node, frame, depth, awaited=awaited)
        if t == 'new_expression':
            ctor = node.child_by_field_name('constructor')
            name = text(ctor, src)
            if name == 'Date': return {'type': 'string', 'format': 'date-time'}
            v = self.ev.deref(self.ev.ev(ctor, frame.ctx))
            if isinstance(v, ClassV):
                return self.class_value(v, node, frame)
            if isinstance(v, CallV) and self.sc.library_of(v) == 'mongoose-model':
                return self.mongoose_serialization.document(self.sc.mongoose_model_ref(v))
            if isinstance(v, ExtV) and v.path and v.path[-1] in ('Map',): return {'type': 'object'}
            if isinstance(v, ExtV) and v.path and v.path[-1] in ('Set', 'Array'): return {'type': 'array'}
            return unknown('constructed-external ' + name[:60])
        if t in ('arrow_function', 'function_expression'): return unknown('function-value')
        if t == 'spread_element':
            return self.infer(node.named_children[0], frame, depth + 1)
        return unknown('expression ' + t)

    def frame_facts(self, frame):
        while frame is not None:
            if frame.__dict__.get('facts') is not None: return frame.facts
            frame = frame.parent
        return None

    def union(self, schemas):
        out = []
        for s in schemas:
            if s is None or s.get('x-sade-void'): continue
            if s not in out: out.append(s)
        if not out: return {}
        if len(out) == 1: return out[0]
        known = [s for s in out if not s.get('x-sade-unknown')]
        if len(known) == 1 and len(out) == 2 and any(s.get('type') == 'null' for s in out): return nullable(known[0])
        return {'anyOf': out}

    def infer_object(self, node, frame, depth):
        f = frame.file
        props, required, parts = {}, [], []
        for c in node.named_children:
            if c.type == 'pair':
                k = c.child_by_field_name('key')
                if k.type == 'computed_property_name':
                    kv = self.ev.ev(k.named_children[0] if k.named_children else None, frame.ctx)
                    if not isinstance(kv, Const): continue
                    name = str(kv.value)
                else:
                    name = string_value(k, f.src) if k.type == 'string' else text(k, f.src)
                s = self.infer(c.child_by_field_name('value'), frame, depth + 1) or {}
            elif c.type == 'shorthand_property_identifier':
                name = text(c, f.src)
                s = self.infer_identifier(c, frame, depth + 1) or {}
            elif c.type == 'spread_element':
                inner = self.infer(c.named_children[0], frame, depth + 1) or {}
                if self.mongoose_serialization.is_document(inner):
                    return unknown('mongoose-document-spread')
                inner = self.sc.deref(inner)
                if inner.get('properties'):
                    for k2, v2 in inner['properties'].items():
                        props[k2] = v2
                        if k2 in (inner.get('required') or []) and k2 not in required: required.append(k2)
                else:
                    parts.append(inner)
                continue
            elif c.type == 'method_definition':
                continue
            else:
                continue
            if s.get('x-sade-void'): continue
            s = dict(s)
            if '$ref' not in s and 'allOf' not in s:
                s.setdefault('x-sade-evidence', [f.evidence(c, 'object-literal-property')])
            props[name] = s
            if name not in required: required.append(name)
        out = {'type': 'object', 'properties': props}
        if required: out['required'] = required
        if any(p.get('x-sade-unknown') for p in parts):
            out['x-sade-unknown'] = 'spread-of-unresolved-value'
            out['description'] = 'Object includes spread properties whose shape is not determinable from source.'
        return out

    def binding_frame(self, b, frame):
        return frame if b.file is frame.file else Frame(b.file, None, Ctx(b.file, {}))

    def infer_identifier(self, node, frame, depth, *, awaited=False):
        f = frame.file
        name = text(node, f.src)
        if name in frame.subst and self.own_param(node, frame):
            if self.response_evidence and self.validation_binding_written(node, f):
                return unknown('modified-helper-parameter')
            n2, fr2 = frame.subst[name]
            if self.response_evidence and name in frame.argument_depths:
                actual = n2
                while actual.type in ('parenthesized_expression', 'as_expression', 'non_null_expression'):
                    actual = actual.named_children[0]
                if (self.validation_binding_written(actual, fr2.file) or self.response_argument_effects(frame, allow_producers=True) or
                        (actual.type == 'identifier' and self.response_argument_effects(fr2, exclude=frame.argument_call,
                                                                                     allow_producers=True))):
                    return unknown('unresolved-argument-effects')
            # Re-enter the caller expression at its own depth, not the callee return's depth.
            return self.infer(n2, fr2, frame.argument_depths.get(name, depth + 1), awaited=awaited)
        if name == 'undefined': return {'x-sade-void': True}
        b = self.ix.lookup(f, node, name)
        if b is None:
            return unknown('global ' + name)
        if b.kind == 'var':
            d = b.node
            ta = d.child_by_field_name('type')
            if ta is not None and not b.path:
                return self.response_type(ta, b.file, awaited)
            value = d.child_by_field_name('value')
            if value is None:
                # let x; ... x = expr
                assigned = self.last_assignment(d, name, b.file)
                if assigned is not None: return self.infer(assigned, self.binding_frame(b, frame), depth + 1, awaited=awaited)
                return unknown('declared-without-value ' + name)
            fr = self.binding_frame(b, frame)
            if self.response_evidence and self.validation_binding_written(node, f):
                initial = value
                while initial.type in ('parenthesized_expression', 'await_expression', 'as_expression', 'non_null_expression'):
                    initial = initial.named_children[0]
                if initial.type == 'call_expression': return unknown('reassigned-call-result')
            if b.path:
                # const [a, b] = await Promise.all([...]) / const { data } = await x
                base = self.infer(value, fr, depth + 1)
                for p in b.path:
                    base = self.sc.deref(base or {})
                    if isinstance(p, int):
                        if base.get('prefixItems') and p < len(base['prefixItems']): base = base['prefixItems'][p]
                        elif base.get('type') == 'array': base = base.get('items') or {}
                        else: return unknown('destructured-element')
                    elif p == '...':
                        return base
                    else:
                        if p in (base.get('properties') or {}): base = base['properties'][p]
                        else:
                            # destructured from req.body etc.
                            return unknown('destructured-property ' + p)
                return base
            if value.type in ('arrow_function', 'function_expression'): return unknown('function-value')
            shape = self.infer(value, fr, depth + 1, awaited=awaited)
            if self.mongoose_serialization.contains_document(shape) and (self.validation_binding_written(node, f)
                    or self.mongoose_instance_changed(node, frame)):
                return unknown('modified-mongoose-document')
            return shape
        if b.kind == 'param':
            fn = b.node
            # callback parameter: .then(x => ...), .map(x => ...), Model.find({}, (err, docs) => ...)
            p = fn.parent
            if p is not None and p.type == 'arguments':
                call = p.parent
                callee = call.child_by_field_name('function') if call is not None else None
                if callee is not None and callee.type == 'member_expression':
                    prop = text(callee.child_by_field_name('property'), b.file.src)
                    obj = callee.child_by_field_name('object')
                    if prop == 'then' and b.index == 0:
                        return self.infer(obj, self.binding_frame(b, frame), depth + 1)
                    if prop in ('map', 'forEach', 'filter', 'find', 'some', 'every', 'flatMap') and b.index == 0:
                        arr = self.sc.deref(self.infer(obj, self.binding_frame(b, frame), depth + 1) or {})
                        return arr.get('items') or unknown('array-item')
                    if b.index == 1 and len(self.ev.args_of(call)) >= 1 and self.ev.args_of(call)[-1] == fn:
                        # node-style callback: Model.findById(id, (err, doc) => ...)
                        shape = self.model_call_shape(call, self.binding_frame(b, frame), depth, awaited=True)
                        if shape is not None: return shape
            # typed parameter
            for i, pattern, tnode, default, decs in param_patterns(fn):
                if i == b.index and tnode is not None and not b.path:
                    return self.response_type(tnode, b.file, awaited)
            if frame.parent is not None and fn == frame.func:
                pass
            return unknown('parameter ' + name)
        if b.kind in ('decl', 'import'):
            v = self.ev.binding_value(b, name, frame.ctx if b.file is f else Ctx(b.file, {}))
            return self.value_shape(v, depth)
        if b.kind == 'loop':
            loop = b.node
            right = loop.child_by_field_name('right')
            arr = self.sc.deref(self.infer(right, self.binding_frame(b, frame), depth + 1) or {})
            return arr.get('items') or unknown('loop-item')
        return unknown('binding ' + b.kind)

    def mongoose_instance_changed(self, value, frame):
        """A member alias or an unread helper must not preserve stale serializer deletions."""
        serialization = self.mongoose_serialization
        identities = serialization.instance_identities(self.ev.ev(value, frame.ctx))
        if identities is None: return True
        if not identities: return False
        return self.mongoose_instance_effects(identities, frame)

    def mongoose_instance_effects(self, identities, frame, sources=()):
        serialization = self.mongoose_serialization
        body = frame.func.child_by_field_name('body') if frame.func is not None else frame.file.root
        for node in self.request_header_nodes(body):
            target = None
            if node.type in ('assignment_expression', 'augmented_assignment_expression'):
                target = node.child_by_field_name('left')
            elif node.type == 'update_expression' or (node.type == 'unary_expression' and
                    text(node.child_by_field_name('operator'), frame.file.src) == 'delete'):
                target = node.child_by_field_name('argument')
            while target is not None:
                if serialization.identity(self.ev.deref(self.ev.ev(target, frame.ctx))) in identities: return True
                target = target.child_by_field_name('object') if target.type in ('member_expression', 'subscript_expression') else None
            if node.type != 'call_expression' or self.is_res_chain(node, frame): continue
            callee = self.ev.call_target(node.child_by_field_name('function'), frame.ctx)
            if isinstance(callee, FuncV) and any(default is not None for _,_,_,default,_ in param_patterns(callee.node)):
                return True
            for argument in self.ev.args_of(node):
                actual = serialization.instance_identities(self.ev.ev(argument, frame.ctx))
                if actual is None or identities.intersection(actual): return True
            if isinstance(callee, FuncV):
                key = (callee.file.rel, callee.node.id)
                if len(sources) >= 3 or key in sources or callee.is_bound: return True
                sub = Frame(callee.file, callee.node, Ctx(callee.file, dict(callee.env), callee.this, 1), parent=frame)
                if self.mongoose_instance_effects(identities, sub, (*sources, key)): return True
        return False

    def last_assignment(self, d, name, f):
        scope = d.parent.parent if d.parent is not None else None
        found = None
        stack = [scope] if scope is not None else []
        while stack:
            n = stack.pop()
            if n.type == 'assignment_expression':
                left = n.child_by_field_name('left')
                if left is not None and left.type == 'identifier' and text(left, f.src) == name:
                    found = n.child_by_field_name('right')
            stack.extend(reversed(n.named_children))
        return found

    def value_shape(self, v, depth):
        v = self.ev.deref(v)
        if isinstance(v, Const):
            x = v.value
            if isinstance(x, bool): return {'type': 'boolean'}
            if isinstance(x, int): return {'type': 'integer'}
            if isinstance(x, float): return {'type': 'number'}
            if isinstance(x, str): return {'type': 'string'}
            return {'type': 'null'}
        if isinstance(v, ObjV) and v.node is not None and v.node.type == 'object':
            return self.infer_object(v.node, Frame(v.file, None, v.ctx or Ctx(v.file, {})), depth + 1)
        if isinstance(v, ArrV) and v.node is not None:
            return self.infer(v.node, Frame(v.file if hasattr(v, 'file') else None, None, Ctx(None, {})), depth + 1) if False else {'type': 'array'}
        if isinstance(v, CallV):
            return self.infer(v.node, Frame(v.file, None, v.ctx), depth + 1)
        if isinstance(v, InstV) and isinstance(v.cls, ClassV):
            return self.sc.class_ref(v.cls.node, v.cls.file)
        return unknown('value ' + type(v).__name__)

    def infer_member(self, node, frame, depth):
        f = frame.file
        obj = node.child_by_field_name('object')
        prop_node = node.child_by_field_name('property') or node.child_by_field_name('index')
        prop = string_value(prop_node, f.src) if prop_node is not None and prop_node.type == 'string' else text(prop_node, f.src)
        names = self.req_root(node, frame)
        if names is not None:
            if names and names[0] == 'body' and len(names) == 1: return unknown('request-body-echo', 'Echoes the request body.')
            if len(names) == 2 and names[0] == 'file' and names[1] in MULTER_FILE: return dict(MULTER_FILE[names[1]])
            facts = self.frame_facts(frame)
            if facts is not None and len(names) == 2:
                if names[0] == 'body':
                    for s0, _, _ in facts.body_schemas:
                        ps = (self.sc.deref(s0).get('properties') or {}).get(names[1])
                        if ps: return ps
                    bf = facts.body_fields.get(names[1])
                    if bf and bf[0] and not bf[0].get('x-sade-unknown'): return bf[0]
                where = REQ_LOCATIONS.get(names[0])
                p = facts.params.get((where, names[1] if where != 'header' else names[1].lower())) if where else None
                if p: return p['schema']
            return {'type': 'string'} if names and names[0] in ('params', 'query', 'headers') else unknown('request-value')
        if prop == 'length': return {'type': 'integer'}
        if prop in ('message', 'name', 'stack') and obj.type == 'identifier':
            b = self.ix.lookup(f, obj, text(obj, f.src))
            if b is not None and (b.kind == 'catch' or (b.kind == 'param' and re.fullmatch(r'(err|error|e|ex|exception)', text(obj, f.src)))):
                return {'type': 'string', 'x-sade-origin': 'Error.' + prop}
        if obj.type == 'this' or (obj.type == 'member_expression' and text(obj, f.src).startswith('this.')):
            v = self.ev.ev(node, frame.ctx)
            if not is_unknown(v) and not isinstance(v, MemberV): return self.value_shape(v, depth)
        base = self.sc.deref(self.infer(obj, frame, depth + 1) or {})
        props = base.get('properties') or {}
        if prop in props: return props[prop]
        if base.get('format') == 'binary' and prop in MULTER_FILE: return dict(MULTER_FILE[prop])
        if base.get('x-sade-model') and prop in ('dataValues', '_doc'): return base
        if 'x-sade-unknown' in base or not base:
            v = self.ev.ev(node, frame.ctx)
            if isinstance(v, (Const, ObjV)): return self.value_shape(v, depth)
            return unknown('member ' + text(node, f.src)[:60])
        return unknown('member ' + prop + ' not in inferred shape')

    def infer_call(self, node, frame, depth, *, awaited=False):
        f = frame.file
        src = f.src
        fn = node.child_by_field_name('function')
        args = self.ev.args_of(node)
        ftext = text(fn, src)
        last = ftext.rsplit('.', 1)[-1]
        if fn.type == 'member_expression' and last in ('toJSON', 'toObject'):
            shape = self.infer(fn.child_by_field_name('object'), frame, depth + 1)
            if self.mongoose_serialization.is_document(shape):
                if args: return unknown('mongoose-serialization-call-options')
                return self.mongoose_serialization.serialize(shape, last)
        callee = self.ev.call_target(fn, frame.ctx)
        if isinstance(callee, MemberV) and isinstance(callee.base, InstV):
            method = self.ev.inst_member(callee.base, callee.prop, None)
            if isinstance(method, FuncV):
                callee = method
        if isinstance(callee, FuncV):
            binding, path = self.member_path(fn, f)
            if self.response_evidence and self.validation_binding_written(binding, f, member_path=path,
                                                                          follow_aliases=bool(path)):
                return unknown('modified-source-call')
            if self.response_evidence and self.source_call_effects(node, fn, frame):
                return unknown('unresolved-source-call-effects')
            return self.function_result(callee, node, args, frame, depth, awaited)
        if ftext in ('String',) or last in STRING_METHODS or (last == 'sign' and 'jwt' in ftext.lower()) or \
                (last in ('hash', 'hashSync') and 'bcrypt' in ftext.lower()):
            return {'type': 'string'}
        if last == 'toISOString' or ftext in ('dayjs().format', 'moment().format'): return {'type': 'string', 'format': 'date-time'}
        if ftext in ('Number', 'parseFloat', 'Math.round', 'Math.floor', 'Math.ceil', 'Math.max', 'Math.min', 'Math.abs'):
            return {'type': 'number'} if ftext in ('Number', 'parseFloat') else {'type': 'integer'} if ftext in ('Math.round', 'Math.floor', 'Math.ceil') else {'type': 'number'}
        if ftext in ('parseInt', 'Date.now'): return {'type': 'integer'}
        if ftext in ('Boolean',): return {'type': 'boolean'}
        if ftext in ('JSON.stringify',): return {'type': 'string'}
        if ftext in ('Object.keys',): return {'type': 'array', 'items': {'type': 'string'}}
        if ftext in ('Object.assign',) and args:
            parts = [self.sc.deref(self.infer(a, frame, depth + 1) or {}) for a in args]
            return merge_object([p for p in parts if p.get('properties')]) if any(p.get('properties') for p in parts) else unknown('object-assign')
        if self.response_evidence and ftext in ('Promise.all', 'Promise.allSettled', 'Promise.resolve'):
            if self.ix.lookup(f, fn, 'Promise') is not None: return unknown('shadowed-promise-constructor')
            if not awaited: return unknown('unawaited-promise')
        if ftext in ('Promise.all', 'Promise.allSettled') and args and args[0].type == 'array':
            consume_items = awaited and ftext == 'Promise.all'
            items = [self.infer(c, frame, depth + 1, awaited=consume_items) for c in args[0].named_children if c.type != 'comment']
            result = {'type': 'array', 'prefixItems': items}
            if consume_items and items and all(item == items[0] for item in items):
                result['items'] = items[0]
            return result
        if ftext in ('Promise.resolve',) and args: return self.infer(args[0], frame, depth + 1, awaited=awaited)
        if ftext in ('Array.from',) and args: return {'type': 'array'}
        if last in ('uuid', 'v4', 'uuidv4', 'randomUUID'): return {'type': 'string', 'format': 'uuid'}
        if fn.type == 'member_expression':
            obj = fn.child_by_field_name('object')
            if last in ('parse', 'parseAsync') and args and self.validation_scope(node, frame):
                value = self.parsed_receiver(obj, frame)
                if value is not None:
                    if (value.file.rel, value.node.id, last) in self.ev.overwritten_parse_methods:
                        return unknown('zod-method-overwritten')
                    schema = self.sc.zod_value_schema(value, 'output')
                    if schema is not None:
                        if last == 'parseAsync' and not awaited:
                            return unknown('unawaited-zod-parse')
                        return self.sc.strip_required_markers(schema)
            if obj.type == 'identifier' and (text(obj, src) in frame.req or frame.aliases.get(text(obj, src)) in ('get', 'header')) and last in ('get', 'header'):
                return {'type': 'string'}
            if last == 'array' and obj.type == 'call_expression' and text(obj.child_by_field_name('function'), src).endswith('validationResult'):
                return dict(EXPRESS_VALIDATOR_ERRORS)
            if last == 'array' and obj.type == 'identifier':
                b = self.ix.lookup(f, obj, text(obj, src))
                val = b.node.child_by_field_name('value') if b is not None and b.kind == 'var' else None
                if val is not None and val.type == 'call_expression' and text(val.child_by_field_name('function'), b.file.src).endswith('validationResult'):
                    return dict(EXPRESS_VALIDATOR_ERRORS)
            if last in ('toJSON', 'toObject', 'get', 'lean', 'exec', 'populate', 'select', 'sort', 'limit', 'skip', 'orFail', 'then') and \
                    not (last == 'get' and args and string_value(args[0], src) not in (None,) and not text(args[0], src).startswith('{')):
                shape = self.model_call_shape(node, frame, depth, awaited=awaited)
                if shape is not None: return shape
                return self.infer(obj, frame, depth + 1)
            if last in ('map', 'flatMap') and args:
                cb = args[0]
                if cb.type in ('arrow_function', 'function_expression'):
                    body = cb.child_by_field_name('body')
                    rets = self.return_exprs(cb)
                    item = self.union([self.infer(r, frame, depth + 1) for r in rets]) if rets else unknown('map-callback')
                    return {'type': 'array', 'items': item}
                return {'type': 'array'}
            if last in ('filter', 'sort', 'slice', 'reverse', 'concat', 'splice'):
                return self.infer(obj, frame, depth + 1)
            if last in ('find', 'pop', 'shift', 'at') and not self.model_value(obj, frame):
                arr = self.sc.deref(self.infer(obj, frame, depth + 1) or {})
                if arr.get('type') == 'array': return arr.get('items') or {}
            if last in ('includes', 'some', 'every', 'has', 'startsWith', 'endsWith', 'test'): return {'type': 'boolean'}
            if last in ('reduce',): return unknown('reduce-result')
            shape = self.model_call_shape(node, frame, depth, awaited=awaited)
            if shape is not None: return shape
        if isinstance(callee, ExtV):
            return unknown('external-call ' + ftext[:60], 'Value returned by external function `' + ftext[:60] + '` is not determinable from source.')
        return unknown('call ' + ftext[:60], 'Value returned by `' + ftext[:60] + '` is not determinable from source.')

    def response_type(self, annotation, file, awaited):
        node = annotation
        while node.type in ('type_annotation', 'parenthesized_type') and node.named_children:
            node = node.named_children[-1]
        if self.response_evidence and not awaited and node.type == 'generic_type':
            if text(node.child_by_field_name('name'), file.src) in ('Promise', 'PromiseLike'):
                return unknown('unawaited-promise')
        return self.sc.ts(annotation, file)

    def fresh_response_value(self, node, frame, sources=(), depth=0):
        """A closed data expression, without getters, callbacks or captured mutable values."""
        if node is None or depth > 8: return False
        kind = node.type
        if kind in ('number', 'string', 'true', 'false', 'null'): return True
        if kind in ('parenthesized_expression', 'await_expression', 'as_expression', 'non_null_expression'):
            return bool(node.named_children) and self.fresh_response_value(node.named_children[0], frame, sources, depth + 1)
        if kind == 'array':
            return all(self.fresh_response_value(c, frame, sources, depth + 1)
                       for c in node.named_children if c.type != 'comment')
        if kind == 'object':
            for child in node.named_children:
                if child.type == 'comment': continue
                if child.type == 'pair':
                    key = child.child_by_field_name('key')
                    if key.type not in ('property_identifier', 'string', 'number'): return False
                    value = child.child_by_field_name('value')
                elif child.type == 'shorthand_property_identifier':
                    value = child
                else:
                    return False
                if not self.fresh_response_value(value, frame, sources, depth + 1): return False
            return True
        if kind in ('identifier', 'shorthand_property_identifier'):
            if self.validation_binding_written(node, frame.file): return False
            name = text(node, frame.file.src)
            if name in frame.subst and self.own_param(node, frame):
                actual, caller = frame.subst[name]
                return self.fresh_response_value(actual, caller, sources, depth + 1)
            binding = self.ix.lookup(frame.file, node, name)
            if binding is None or binding.kind != 'var' or binding.path: return False
            owner = binding.node.parent
            while owner is not None and owner.type not in FUNCTION_TYPES:
                owner = owner.parent
            # Globals and closure captures can be changed by calls outside this body.
            if binding.file is not frame.file or owner != frame.func: return False
            return self.fresh_response_value(binding.node.child_by_field_name('value'), frame, sources, depth + 1)
        if kind == 'call_expression':
            return self.pure_response_producer(node, frame, sources)
        return False

    def pure_response_producer(self, call, frame, sources=()):
        """Prove only straight-line source functions that build and return closed data."""
        if len(sources) >= 5 or not self.validation_scope(call, frame): return False
        fn = call.child_by_field_name('function')
        target = self.ev.call_target(fn, frame.ctx)
        if not isinstance(target, FuncV) or target.is_bound or any(c.type == '*' for c in target.node.children):
            return False
        key = (target.file.rel, target.node.id)
        if key in sources: return False
        binding, path = self.member_path(fn, frame.file)
        if (self.validation_binding_written(binding, frame.file, member_path=path, follow_aliases=bool(path))
                or self.source_call_effects(call, fn, frame)): return False
        args = self.ev.args_of(call)
        if not all(self.fresh_response_value(arg, frame, sources) for arg in args): return False
        sub = Frame(target.file, target.node, Ctx(target.file, dict(target.env), target.this, 1), parent=frame)
        for i, pattern, annotation, default, decorators in param_patterns(target.node):
            if pattern is None or pattern.type != 'identifier': return False
            if i < len(args): sub.subst[text(pattern, target.file.src)] = (args[i], frame)
            # An unread default still executes and can mutate earlier arguments.
            # Parameter initializers are outside this straight-line body proof.
            else: return False
        sources = (*sources, key)
        body = target.node.child_by_field_name('body')
        if body is None: return False
        if body.type != 'statement_block': return self.fresh_response_value(body, sub, sources)
        for statement in body.named_children:
            if statement.type == 'comment': continue
            if statement.type in ('lexical_declaration', 'variable_declaration'):
                for declaration in statement.named_children:
                    if declaration.type == 'comment': continue
                    name = declaration.child_by_field_name('name')
                    if (declaration.type != 'variable_declarator' or name is None or name.type != 'identifier'
                            or not self.fresh_response_value(declaration.child_by_field_name('value'), sub, sources)):
                        return False
            elif statement.type == 'return_statement':
                values = [c for c in statement.named_children if c.type != 'comment']
                return len(values) == 1 and self.fresh_response_value(values[0], sub, sources)
            else:
                return False
        return False

    def response_argument_effects(self, frame, *, exclude=None, allow_producers=False):
        """Object-wrapper propagation needs a body without unread normal-path calls."""
        if frame.func is None: return True
        enclosing = set()
        while exclude is not None and exclude != frame.func:
            enclosing.add(exclude.id)
            exclude = exclude.parent
        for node in self.request_header_nodes(frame.func.child_by_field_name('body')):
            if node.type in ('try_statement', 'assignment_expression', 'augmented_assignment_expression',
                             'update_expression', 'for_in_statement'): return True
            if node.type == 'unary_expression' and text(node.child_by_field_name('operator'), frame.file.src) == 'delete':
                return True
            # Enclosing calls execute after the handoff argument has been evaluated.
            if node.id in enclosing or node.type not in ('call_expression', 'new_expression'): continue
            parent = node.parent
            while parent is not None and parent != frame.func and parent.type != 'throw_statement':
                parent = parent.parent
            if parent is None or parent.type != 'throw_statement':
                if allow_producers and node.type == 'call_expression' and self.pure_response_producer(node, frame):
                    continue
                return True
        return False

    def function_result(self, fv, call, args, frame, depth, awaited):
        if any(c.type == '*' for c in fv.node.children): return unknown('generator-result')
        unawaited = any(c.type == 'async' for c in fv.node.children) and not awaited
        detached = (fv.is_bound or unawaited or any(arg.type == 'spread_element' for arg in args)
                    or not self.validation_scope(call, frame))
        if self.response_evidence and detached:
            return unknown('unresolved-helper-result')
        rt = fv.node.child_by_field_name('return_type')
        if rt is not None:
            s = self.response_type(rt, fv.file, awaited)
            if s.get('x-sade-unknown') == 'unawaited-promise': return s
            if not s.get('x-sade-unknown') and not s.get('x-sade-void'): return s
        if self._source_return_depth >= 5: return unknown('call-depth-limit')
        sub = Frame(fv.file, fv.node, Ctx(fv.file, dict(fv.env), fv.this, 1), parent=frame, depth=frame.depth + 1)
        sub.validation_detached = detached
        sub.argument_call = call
        for i, pattern, tnode, default, decs in param_patterns(fv.node):
            if pattern is None or pattern.type != 'identifier': continue
            if i < len(args):
                sub.subst[text(pattern, fv.file.src)] = (args[i], frame)
                sub.argument_depths[text(pattern, fv.file.src)] = depth + 1
            elif default is not None:
                sub.subst[text(pattern, fv.file.src)] = (default, sub)
        rets = self.return_exprs(fv.node)
        if not rets: return {'x-sade-void': True} if fv.node.child_by_field_name('body') is not None and \
            fv.node.child_by_field_name('body').type == 'statement_block' else unknown('no-return')
        if len(rets) > 6: return unknown('return-alternative-limit')
        self._source_return_depth += 1
        try:
            # Each source body has its own expression budget; source calls are bounded separately.
            shapes = [self.infer(r, sub, 0, awaited=awaited) for r in rets]
        finally:
            self._source_return_depth -= 1
        if any(s is None or s.get('x-sade-unknown') for s in shapes):
            return unknown('unresolved-return-alternative')
        known = [s for s in shapes if s and not s.get('x-sade-unknown') and not s.get('x-sade-void')]
        return self.union(known) if known else (shapes[0] if shapes else unknown('function-result'))

    def class_value(self, cls, node, frame):
        return self.sc.class_ref(cls.node, cls.file)

    # ---------- ORM model calls ----------
    def model_value(self, node, frame):
        """Expression -> ('mongoose'|'sequelize'|'prisma'|'typeorm'|'name', schema thunk) when it denotes a model / repository."""
        v = self.ev.deref(self.ev.ev(node, frame.ctx))
        model = self.model_of_value(v, node, frame)
        if model is not None and model[0] == 'mongoose-document':
            # Evaluator source returns erase Promise consumption; verify the actual receiver expression too.
            shape = self.infer(node, frame)
            if shape is None or shape.get('x-sade-unknown'): return None
        return model

    def model_of_value(self, v, node=None, frame=None):
        sc = self.sc
        if isinstance(v, CallV):
            lib = sc.library_of(v)
            if lib == 'mongoose-model':
                name = self.ev.ev(v.args[0], v.ctx) if v.args else None
                if isinstance(name, Const) and isinstance(name.value, str):
                    return ('mongoose', lambda: sc.mongoose_model_ref(v))
                return None
            document = self.mongoose_document_model(v)
            if document is not None: return ('mongoose-document', lambda: sc.mongoose_model_ref(document))
            ft = text(v.node.child_by_field_name('function') or v.node, v.file.src) if v.node.type == 'call_expression' else ''
            if ft.endswith('.define'):
                args = self.ev.args_of(v.node)
                name = string_value(args[0], v.file.src) if args else None
                if name and name in sc.models(): return ('sequelize', sc.models()[name])
            if ft.endswith('getRepository') or ft.endswith('getMongoRepository') or ft.endswith('getCustomRepository'):
                args = self.ev.args_of(v.node)
                if args:
                    ent = self.ev.deref(self.ev.ev(args[0], v.ctx))
                    if isinstance(ent, ClassV): return ('typeorm', lambda: sc.class_ref(ent.node, ent.file))
        if isinstance(v, ClassV):
            reg = sc.models()
            if v.name in reg: return ('class', lambda: sc.class_ref(v.node, v.file) if self.is_decorated_model(v) else reg[v.name]())
            sup = self.ev.superclass(v)
            if isinstance(sup, (ExtV, MemberV, CallV)): return ('class', lambda: sc.class_ref(v.node, v.file))
        if isinstance(v, InstV):
            tnode = v.fields.get('__type_node__')
            if isinstance(v.cls, ExtV) and v.cls.path and v.cls.path[-1] in ('Repository', 'Model', 'MongoRepository', 'EntityRepository', 'TreeRepository') and tnode is not None:
                return ('mongoose' if v.cls.module == 'mongoose' else 'typeorm' if v.cls.module == 'typeorm' else v.cls.module,
                        lambda: self.type_arg_schema(tnode, v))
        if isinstance(v, MemberV):
            base = v.base
            # prisma.user / this.prisma.user
            if sc.prisma_models and self.is_prisma(base):
                name = sc.prisma_name(v.prop)
                if name: return ('prisma', lambda: sc.prisma_model(name))
            # db.User / models.User (dynamic sequelize index) -> registry by name
            if re.fullmatch(r'[A-Z]\w*', v.prop or '') and v.prop in sc.models():
                return self.registry_model(v.prop)
        if isinstance(v, (Unknown, ExtV)) and node is not None and node.type == 'identifier' and frame is not None:
            name = text(node, frame.file.src)
            if re.fullmatch(r'[A-Z]\w*', name) and name in sc.models(): return self.registry_model(name)
        if isinstance(v, Unknown) and node is not None and node.type == 'member_expression' and frame is not None:
            prop = text(node.child_by_field_name('property'), frame.file.src)
            if sc.prisma_models and re.search(r'prisma', text(node.child_by_field_name('object'), frame.file.src), re.I):
                name = sc.prisma_name(prop)
                if name: return ('prisma', lambda: sc.prisma_model(name))
            if re.fullmatch(r'[A-Z]\w*', prop) and prop in sc.models(): return self.registry_model(prop)
        return None

    def registry_model(self, name):
        thunk = self.sc.models()[name]
        if self.sc.deref(thunk()).get('x-sade-model', '').startswith('mongoose '): return None
        return ('name', thunk)

    def mongoose_document_model(self, value):
        """A constructed document or consumed single-document query retains its model identity."""
        if value.new:
            model = self.ev.deref(value.callee)
            return model if self.sc.library_of(model) == 'mongoose-model' else None
        parent = value.node.parent
        while parent is not None and parent.type == 'parenthesized_expression': parent = parent.parent
        if parent is None or parent.type != 'await_expression': return None
        current = value
        for _ in range(8):
            callee = current.callee
            if not isinstance(callee, MemberV): return None
            base = self.ev.deref(callee.base)
            if callee.prop in ('findOne', 'findById') and self.sc.library_of(base) == 'mongoose-model':
                return base
            if callee.prop not in QUERY_PASS - {'lean', 'then', 'catch', 'finally'} or not isinstance(base, CallV): return None
            current = base
        return None

    def is_decorated_model(self, cls):
        names = [decorator_parts(d, cls.file.src)[0] for d in decorators_of(cls.node)]
        return any(n in ('Entity', 'Table', 'Schema', 'ObjectType') for n in names)

    def type_arg_schema(self, tnode, inst):
        targs = tnode.child_by_field_name('type_arguments') if tnode.type == 'generic_type' else None
        args = [c for c in (targs.named_children if targs is not None else [])]
        f = inst.fields.get('__type_file__')
        if not args or f is None: return unknown('repository-entity')
        return self.sc.ts(args[0], f)

    def is_prisma(self, v):
        if isinstance(v, InstV):
            c = v.cls
            if isinstance(c, ExtV) and c.module.startswith('@prisma/client'): return True
            if isinstance(c, ClassV):
                sup = self.ev.superclass(c)
                if isinstance(sup, ExtV) and sup.module.startswith('@prisma/client'): return True
                if re.search(r'prisma', c.name, re.I): return True
        if isinstance(v, CallV) and isinstance(v.callee, ExtV) and v.callee.module.startswith('@prisma/client'): return True
        if isinstance(v, ExtV) and ('prisma' in v.module.lower()): return True
        if isinstance(v, MemberV) and re.search(r'prisma', v.prop or '', re.I): return True
        if isinstance(v, Unknown): return False
        return False

    def model_call_shape(self, node, frame, depth, *, awaited=False):
        """`Model.find(...)...exec()` -> schema with inferred confidence, or None."""
        f = frame.file
        calls = []
        cur = node
        while cur is not None and cur.type in ('call_expression', 'await_expression', 'parenthesized_expression', 'member_expression'):
            if cur.type == 'call_expression':
                fn = cur.child_by_field_name('function')
                if fn is None or fn.type != 'member_expression': break
                mname = text(fn.child_by_field_name('property'), f.src)
                if mname in ('getRepository', 'getMongoRepository', 'getTreeRepository', 'getCustomRepository', 'model') and calls:
                    break           # the call itself denotes the model / repository
                calls.insert(0, (mname, self.ev.args_of(cur), cur))
                cur = fn.child_by_field_name('object')
            elif cur.type == 'member_expression':
                break
            else:
                cur = cur.named_children[0] if cur.named_children else None
        if not calls or cur is None: return None
        model = self.model_value(cur, frame)
        if model is None and cur.type == 'new_expression':
            cur = cur.child_by_field_name('constructor')
            if cur is None: return None
            model = self.model_value(cur, frame)
            constructor = self.ev.deref(self.ev.ev(cur, frame.ctx))
            if model is not None and model[0] == 'mongoose' and isinstance(constructor, InstV) and \
                    isinstance(constructor.cls, ExtV) and constructor.cls.module == 'mongoose' and \
                    constructor.cls.path[-1:] == ('Model',) and constructor.fields.get('__type_node__') is not None:
                model = ('mongoose-document', model[1])
        if model is None: return None
        kind, thunk = model
        primary = None
        for name, args, n in calls:
            if name in QUERY_PASS: continue
            primary = (name, args, n); break
        if primary is None: return None
        name, args, n = primary
        query_lean = False
        if kind in ('mongoose', 'mongoose-document'):
            if self.response_evidence and not awaited: return unknown('unawaited-mongoose-result')
            if kind == 'mongoose-document':
                return self.inferred(self.mongoose_serialization.document(thunk()), 'mongoose document save') if name == 'save' and len(calls) == 1 else unknown('mongoose-document-call')
            if name == 'save': return None
            following = calls[calls.index(primary) + 1:]
            for method, arguments, _ in following:
                if method != 'lean': continue
                if not arguments: query_lean = True
                elif len(arguments) == 1:
                    flag = self.ev.ev(arguments[0], frame.ctx)
                    if not isinstance(flag, Const) or not isinstance(flag.value, bool): return unknown('mongoose-lean-options')
                    query_lean = flag.value
                else: return unknown('mongoose-lean-options')
            if any(method not in QUERY_PASS - {'then', 'catch', 'finally'} for method, _, _ in following):
                return unknown('mongoose-query-chain')
            if any(method == 'populate' for method, _, _ in following):
                if name not in ('find', 'findOne', 'findById'): return unknown('mongoose-populate-query')
                if len(args) > 1 or any(method in ('select', 'setOptions') for method, _, _ in following):
                    return unknown('mongoose-populate-query-options')
                populated = self.mongoose_populate_shape(thunk(), following, frame, lean=query_lean)
                if populated.get('x-sade-unknown'): return populated
                if not query_lean:
                    populated = self.mongoose_serialization.document(populated)
                s = {'type': 'array', 'items': populated} if name == 'find' else nullable(populated)
                return self.inferred(s, 'mongoose model ' + name + ' populate')
        if kind == 'prisma':
            include = select = None
            if args:
                o = self.ev.deref(self.ev.ev(args[0], frame.ctx))
                if isinstance(o, ObjV):
                    for key in ('include', 'select'):
                        if key in o.props:
                            sel = self.ev.deref(self.ev.obj_get(o, key))
                            if isinstance(sel, ObjV):
                                keys = [k for k in sel.props if not (isinstance(self.ev.obj_get(sel, k), Const) and self.ev.obj_get(sel, k).value is False)]
                                if key == 'include': include = keys
                                else: select = keys
            pname = None
            v = self.ev.deref(self.ev.ev(cur, frame.ctx))
            if isinstance(v, MemberV): pname = self.sc.prisma_name(v.prop)
            if pname is None and cur.type == 'member_expression':
                pname = self.sc.prisma_name(text(cur.child_by_field_name('property'), f.src))
            base = (self.sc.prisma_model(pname, include, select) if pname and (include or select) else thunk())
            if name in ('findMany',): s = {'type': 'array', 'items': base}
            elif name in PRISMA_ONE: s = base if name not in ('findUnique', 'findFirst') else nullable(base)
            elif name in ('count',): s = {'type': 'integer'}
            elif name in ('createMany', 'updateMany', 'deleteMany'): s = {'type': 'object', 'properties': {'count': {'type': 'integer'}}}
            elif name in ('aggregate', 'groupBy'): s = unknown('prisma-aggregate')
            else: return None
            return self.inferred(s, 'prisma-client ' + name)
        if name in MANY:
            base = thunk()
            if kind == 'mongoose' and name == 'find' and not query_lean:
                base = self.mongoose_serialization.document(base)
            s = {'type': 'array', 'items': base}
        elif name in ONE or (name == 'update' and kind in ('typeorm',)):
            s = thunk()
            if kind == 'mongoose' and not query_lean:
                s = self.mongoose_serialization.document(s)
            if kind == 'mongoose' and name in ('findOne', 'findById'): s = nullable(s)
        elif name in COUNTS:
            s = {'type': 'integer'}
        elif name == 'findAndCountAll':
            s = {'type': 'object', 'properties': {'count': {'type': 'integer'}, 'rows': {'type': 'array', 'items': thunk()}}}
        elif name in ('findAndCount', 'findAndCountBy'):
            s = {'type': 'array', 'prefixItems': [{'type': 'array', 'items': thunk()}, {'type': 'integer'}]}
        elif name == 'findOrCreate':
            s = {'type': 'array', 'prefixItems': [thunk(), {'type': 'boolean'}]}
        elif name in ('paginate',):
            s = unknown('paginate-plugin-result')
        else:
            return None
        return self.inferred(s, kind + ' model ' + name)

    def mongoose_populate_shape(self, schema, calls, frame, *, lean=False):
        # shortcut: only literal top-level paths; add nested paths/options with their own evidence rules.
        out = copy.deepcopy(self.sc.deref(schema))
        owner = next((e.get('file') for e in out.get('x-sade-evidence', []) if e.get('rule') == 'mongoose-model'), None)
        props = out.get('properties')
        if not isinstance(props, dict): return unknown('mongoose-populate-parent')
        source_props = dict(props)
        for method, args, _ in calls:
            if method != 'populate': continue
            path = string_value(args[0], frame.file.src) if len(args) == 1 else None
            if not path or not re.fullmatch(r'[A-Za-z_$][\w$]*', path) or path not in props:
                return unknown('mongoose-populate-path-or-options')
            field = self.sc.deref(source_props[path])
            array = field.get('type') == 'array'
            target = self.sc.deref(field.get('items', {})) if array else field
            ref = field.get('x-sade-ref-model') or target.get('x-sade-ref-model')
            populated = self.sc.mongoose_ref_model(ref, owner) if isinstance(ref, str) else unknown('mongoose-populate-ref')
            if not lean:
                populated = self.mongoose_serialization.document(populated)
            if array:
                props[path] = {**field, 'items': populated}
            else:
                props[path] = nullable(populated)
        return out

    def inferred(self, s, how):
        s = dict(s)
        s['x-sade-confidence'] = 'inferred-from-model-call'
        s['x-sade-inferred-from'] = how
        return s
