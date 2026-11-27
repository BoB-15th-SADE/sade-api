// Compares an uploaded OpenAPI document with the one generated from code for the same service.
// Operations pair by method and path (path variable names ignored). Within a pair: query/header/cookie
// parameters, the JSON request body, success status codes and the JSON success response body.
// Descriptions, examples and tags are not compared. A schema the code scanner could not determine
// (x-sade-unknown, or no schema at all) is "unchecked", never a difference.

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);
const METHODS = ['get', 'put', 'post', 'delete', 'patch', 'head', 'options', 'trace'] as const;

export type DiffKind = 'spec-only' | 'code-only' | 'changed';
export interface FieldDiff { part: string; name: string; kind: DiffKind; spec?: string; code?: string }
export interface OperationDiff { method: string; path: string; specPath?: string; codePath?: string; diffs: FieldDiff[]; unchecked: string[] }
export interface SpecDiff {
  matched: OperationDiff[]; changed: OperationDiff[]; specOnly: OperationDiff[]; codeOnly: OperationDiff[];
  // Set when the two documents declare different server paths: whether paths were paired with them
  // (joined) or without them, whichever paired more operations.
  servers: { spec: string; code: string; joined: boolean } | null;
}

function resolve(doc: Obj, value: unknown, seen = new Set<string>()): Obj | null {
  if (!isObj(value)) return null;
  const ref = value.$ref;
  if (typeof ref !== 'string') return value;
  if (seen.has(ref) || !ref.startsWith('#/')) return null;
  let node: unknown = doc;
  for (const key of ref.slice(2).split('/')) node = isObj(node) ? node[key.replace(/~1/g, '/').replace(/~0/g, '~')] : undefined;
  return resolve(doc, node, new Set([...seen, ref]));
}

const serverPath = (doc: Obj) => {
  const url = Array.isArray(doc.servers) && isObj(doc.servers[0]) && typeof doc.servers[0].url === 'string' ? doc.servers[0].url : '';
  const path = url.replace(/^[a-z]+:\/\/[^/]+/i, '').replace(/\{[^}]*\}/g, '');
  return path === '/' ? '' : path.replace(/\/+$/, '');
};
export const normalizePath = (path: string) => (path.replace(/\{[^}]*\}/g, '{}').replace(/\/+$/, '') || '/');

interface Op { method: string; path: string; op: Obj; item: Obj }
function operations(doc: Obj): Op[] {
  const out: Op[] = [];
  for (const [path, raw] of Object.entries(isObj(doc.paths) ? doc.paths : {})) {
    const item = resolve(doc, raw);
    if (!item || !path.startsWith('/')) continue;
    for (const method of METHODS) if (isObj(item[method])) out.push({ method: method.toUpperCase(), path, op: item[method] as Obj, item });
  }
  return out;
}

// Flattens a schema to field paths ("items[].price") with a type name. "unknown" marks undeterminable schemas.
function fields(doc: Obj, schema: unknown, prefix = '', depth = 0, seen = new Set<string>(), out = new Map<string, string>()) {
  const ref = isObj(schema) && typeof schema.$ref === 'string' ? schema.$ref : null;
  if (ref && seen.has(ref)) return out;
  const s = resolve(doc, schema);
  if (!s || depth > 6) return out;
  const nextSeen = ref ? new Set([...seen, ref]) : seen;
  if (s['x-sade-unknown']) { out.set(prefix, 'unknown'); return out; }
  for (const key of ['allOf', 'oneOf', 'anyOf']) if (Array.isArray(s[key])) for (const sub of s[key] as unknown[]) fields(doc, sub, prefix, depth + 1, nextSeen, out);
  const type = typeof s.type === 'string' ? s.type : Array.isArray(s.type) ? (s.type as string[]).find(t => t !== 'null') : isObj(s.properties) ? 'object' : undefined;
  if (prefix && type) out.set(prefix, type);
  if (type === 'array') fields(doc, s.items, `${prefix}[]`, depth + 1, nextSeen, out);
  if (isObj(s.properties)) for (const [name, prop] of Object.entries(s.properties)) fields(doc, prop, prefix ? `${prefix}.${name}` : name, depth + 1, nextSeen, out);
  if (!prefix && !type && !out.size && !['allOf', 'oneOf', 'anyOf'].some(k => k in s)) out.set('', 'unknown');
  return out;
}

const jsonSchema = (doc: Obj, holder: unknown) => {
  const content = resolve(doc, holder)?.content;
  if (!isObj(content)) return undefined;
  const key = Object.keys(content).find(k => /json/i.test(k)) ?? Object.keys(content)[0];
  const media = key ? content[key] : undefined;
  return isObj(media) ? media.schema : undefined;
};

const sameType = (a: string, b: string) => a === b || (['integer', 'number'].includes(a) && ['integer', 'number'].includes(b));

function compareSchemas(part: string, specDoc: Obj, spec: unknown, codeDoc: Obj, code: unknown, diff: OperationDiff) {
  const s = fields(specDoc, spec), c = fields(codeDoc, code);
  if (!s.size && !c.size) return;
  if (!s.size || !c.size || s.get('') === 'unknown' || c.get('') === 'unknown') { diff.unchecked.push(part); return; }
  for (const [name, type] of s) {
    if (!name) continue;
    const other = c.get(name);
    if (other === undefined) diff.diffs.push({ part, name, kind: 'spec-only', spec: type });
    else if (type === 'unknown' || other === 'unknown') diff.unchecked.push(`${part} ${name}`);
    else if (!sameType(type, other)) diff.diffs.push({ part, name, kind: 'changed', spec: type, code: other });
  }
  for (const [name, type] of c) if (name && !s.has(name)) diff.diffs.push({ part, name, kind: 'code-only', code: type });
}

function parameters(doc: Obj, { op, item }: Op) {
  const out = new Map<string, boolean>();
  for (const raw of [...(Array.isArray(item.parameters) ? item.parameters : []), ...(Array.isArray(op.parameters) ? op.parameters : [])]) {
    const p = resolve(doc, raw);
    if (!p || typeof p.name !== 'string' || typeof p.in !== 'string' || p.in === 'path') continue;
    out.set(`${p.in} ${p.in === 'header' ? p.name.toLowerCase() : p.name}`, p.required === true);
  }
  return out;
}

const success = (doc: Obj, op: Obj) => Object.keys(isObj(op.responses) ? op.responses : {}).filter(code => /^2\d\d$/.test(code)).map(code => [code, resolve(doc, (op.responses as Obj)[code])] as const);

function compareOperation(specDoc: Obj, s: Op, codeDoc: Obj, c: Op, path: string): OperationDiff {
  const diff: OperationDiff = { method: s.method, path, specPath: s.path, codePath: c.path, diffs: [], unchecked: [] };
  const sp = parameters(specDoc, s), cp = parameters(codeDoc, c);
  for (const [key, required] of sp) {
    const [where, name] = [key.slice(0, key.indexOf(' ')), key.slice(key.indexOf(' ') + 1)];
    if (!cp.has(key)) diff.diffs.push({ part: `parameter.${where}`, name, kind: 'spec-only', spec: required ? 'required' : 'optional' });
    else if (cp.get(key) !== required) diff.diffs.push({ part: `parameter.${where}`, name, kind: 'changed', spec: required ? 'required' : 'optional', code: cp.get(key) ? 'required' : 'optional' });
  }
  for (const [key, required] of cp) if (!sp.has(key)) diff.diffs.push({ part: `parameter.${key.slice(0, key.indexOf(' '))}`, name: key.slice(key.indexOf(' ') + 1), kind: 'code-only', code: required ? 'required' : 'optional' });
  compareSchemas('request', specDoc, jsonSchema(specDoc, s.op.requestBody), codeDoc, jsonSchema(codeDoc, c.op.requestBody), diff);
  const sr = success(specDoc, s.op), cr = success(codeDoc, c.op);
  const shared = sr.filter(([code]) => cr.some(([other]) => other === code));
  if (sr.length && cr.length && !shared.length) diff.diffs.push({ part: 'status', name: '2xx', kind: 'changed', spec: sr.map(([code]) => code).join(', '), code: cr.map(([code]) => code).join(', ') });
  // When the status codes differ, the first success response on each side is still compared.
  const pairs = shared.length ? shared.map(([code, r]) => [code, r, cr.find(([other]) => other === code)![1]] as const) : sr.length && cr.length ? [[sr[0]![0], sr[0]![1], cr[0]![1]] as const] : [];
  for (const [code, specResponse, codeResponse] of pairs) compareSchemas(`response.${code}`, specDoc, jsonSchema(specDoc, specResponse), codeDoc, jsonSchema(codeDoc, codeResponse), diff);
  return diff;
}

function pair(specOps: Op[], codeOps: Op[], strip: { spec: string; code: string }) {
  const key = (method: string, path: string) => `${method} ${normalizePath(path)}`;
  const full = (prefix: string, path: string) => normalizePath(`${prefix}${path}`);
  const code = new Map(codeOps.map(o => [key(o.method, full(strip.code, o.path)), o]));
  return specOps.filter(o => code.has(key(o.method, full(strip.spec, o.path)))).length;
}

export function diffSpecs(specDoc: Obj, codeDoc: Obj): SpecDiff {
  const specOps = operations(specDoc), codeOps = operations(codeDoc);
  const sp = serverPath(specDoc), cp = serverPath(codeDoc);
  // Pair by the full path (server path + path) or by the path alone, whichever pairs more operations.
  const candidates = [{ spec: sp, code: cp }, { spec: '', code: '' }];
  const best = candidates.reduce((a, b) => pair(specOps, codeOps, b) > pair(specOps, codeOps, a) ? b : a);
  const full = (prefix: string, o: Op) => normalizePath(`${prefix}${o.path}`);
  const codeByKey = new Map(codeOps.map(o => [`${o.method} ${full(best.code, o)}`, o]));
  const result: SpecDiff = { matched: [], changed: [], specOnly: [], codeOnly: [], servers: sp !== cp ? { spec: sp, code: cp, joined: best.spec === sp && best.code === cp } : null };
  const used = new Set<Op>();
  for (const s of specOps) {
    const path = full(best.spec, s), c = codeByKey.get(`${s.method} ${path}`);
    if (!c) { result.specOnly.push({ method: s.method, path: s.path, specPath: s.path, diffs: [], unchecked: [] }); continue; }
    used.add(c);
    const d = compareOperation(specDoc, s, codeDoc, c, s.path);
    (d.diffs.length ? result.changed : result.matched).push(d);
  }
  for (const c of codeOps) if (!used.has(c)) result.codeOnly.push({ method: c.method, path: c.path, codePath: c.path, diffs: [], unchecked: [] });
  const order = (a: OperationDiff, b: OperationDiff) => a.path.localeCompare(b.path) || a.method.localeCompare(b.method);
  for (const list of [result.matched, result.changed, result.specOnly, result.codeOnly]) list.sort(order);
  return result;
}
