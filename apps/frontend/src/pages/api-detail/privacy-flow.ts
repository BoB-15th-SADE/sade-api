// Where a personal value goes, named from the sink the code trace wrote: which database (and table) it is read from
// or written to, which mail or HTTP client sends it, which logger call writes it. The API details page and the Flows
// "Goes to" column both name sinks here, so the two read the same.
// A label is an English template with values (`text`, `vars`), put through t() where it shows. `key` is the same in
// every language, so grouping does not depend on the screen language. `sentence` says the same as a sentence about
// the value ({field} plus the same vars), for the API details page, where the field is not in a column of its own.
import type { PrivacySink, PrivacyTrace } from '../../api/types';
import type { T, Vars } from '../../i18n/i18n';

export interface SinkLabel { text: string; vars?: Vars; sentence: string; key: string; guessed: boolean }

// Clients that belong to one database engine, so the sink itself names it, and the database kinds (`system`) the
// code worker writes. An ORM or query builder (drizzle, prisma, typeorm, sequelize, knex, a JPA repository ...) can
// sit on any engine: it reads as "DB" unless the sink's `system` says which engine its connection is.
const ENGINES: Record<string, string> = {
  redis: 'Redis', ioredis: 'Redis',
  mongodb: 'MongoDB', mongoose: 'MongoDB',
  pg: 'PostgreSQL', postgres: 'PostgreSQL', postgresql: 'PostgreSQL',
  mysql: 'MySQL', mysql2: 'MySQL', mariadb: 'MariaDB',
  sqlite: 'SQLite', sqlserver: 'SQL Server', oracle: 'Oracle', cockroachdb: 'CockroachDB',
};
// Mail clients the code worker recognises (MAIL_CALLS): a send there is mail, not a plain HTTP call.
const MAIL_LIBRARIES = new Set(['nodemailer', '@sendgrid/mail', 'resend', 'postmark', 'mailgun.js', '@mailchimp/mailchimp_transactional']);
const READS = new Set(['read', 'select']);
const KIND_ORDER = ['response', 'database', 'http', 'log'];

const clean = (value: unknown) => (typeof value === 'string' && value.trim() ? value.trim() : null);

// "prisma.user" -> prisma; "ioredis" -> Redis; "postgresql" -> PostgreSQL. Null for anything that does not name one engine.
export function engineOf(repository: string | null | undefined): string | null {
  const name = clean(repository)?.split('.')[0]?.toLowerCase();
  return name ? ENGINES[name] ?? null : null;
}

// The short label, then the sentence, both as `text:` so scripts/check-ko.mjs finds them.
const named = ({ text, vars }: { text: string; vars?: Vars }, sentence: { text: string }, guessed: boolean): SinkLabel =>
  ({ text, vars, sentence: sentence.text, guessed, key: `${text}|${JSON.stringify(vars ?? {})}|${guessed}` });

export function sinkLabel(sink: PrivacySink): SinkLabel {
  const guessed = !!sink.guessed;
  if (sink.kind === 'database') {
    // The connection's engine first (drizzle on PostgreSQL), else the one the client itself names.
    const engine = engineOf(sink.system) ?? engineOf(sink.repository);
    const database = clean(sink.database);
    // The database the call is linked to, by name or host, when it says more than the engine already does.
    const db = database && database.toLowerCase() !== engine?.toLowerCase() ? `${engine ?? 'DB'} (${database})` : engine ?? 'DB';
    const table = clean(sink.table);
    const read = READS.has((clean(sink.operation) ?? '').toLowerCase());
    if (table) {
      return read ? named({ text: 'Read from {db} table {table}', vars: { db, table } }, { text: 'Reads {db} table {table} using {field}' }, guessed)
        : named({ text: 'Write to {db} table {table}', vars: { db, table } }, { text: 'Writes {field} to {db} table {table}' }, guessed);
    }
    return read ? named({ text: 'Read from {db}', vars: { db } }, { text: 'Reads {db} using {field}' }, guessed)
      : named({ text: 'Write to {db}', vars: { db } }, { text: 'Writes {field} to {db}' }, guessed);
  }
  if (sink.kind === 'http') {
    const method = clean(sink.method)?.toUpperCase() ?? null;
    const library = clean(sink.library);
    if (method === 'SMTP' || (library && MAIL_LIBRARIES.has(library))) {
      const detail = [method === 'SMTP' ? 'SMTP' : null, library].filter(Boolean).join(', ');
      return detail ? named({ text: 'Email sent ({detail})', vars: { detail } }, { text: '{field} is used to send email ({detail})' }, guessed)
        : named({ text: 'Email sent' }, { text: '{field} is used to send email' }, guessed);
    }
    const detail = [method, clean(sink.target) ?? library].filter(Boolean).join(' ');
    return detail ? named({ text: 'Outbound HTTP call ({detail})', vars: { detail } }, { text: 'Sends {field} outside ({detail})' }, guessed)
      : named({ text: 'Outbound HTTP call' }, { text: 'Sends {field} outside' }, guessed);
  }
  if (sink.kind === 'log') {
    // this.log?.info -> this.log.info: the logger as read, without optional chaining marks.
    const call = clean(sink.call)?.replace(/\?\./g, '.');
    return call ? named({ text: 'Log ({call})', vars: { call } }, { text: '{field} is written to the log ({call})' }, guessed)
      : named({ text: 'Log message' }, { text: '{field} is written to the log' }, guessed);
  }
  if (sink.kind === 'response') return named({ text: 'API response' }, { text: '{field} is returned in the API response' }, guessed);
  // A kind this screen does not know yet: the kind as sent.
  return named({ text: String(sink.kind) }, { text: '{field} → {label}' }, guessed);
}

export const sinkText = (t: T, sink: SinkLabel) => t(sink.text, sink.vars);
// "email 값을 Redis에 저장해요": what happens to the field's value, as one sentence.
export const flowSentence = (t: T, field: string, sink: SinkLabel) =>
  t(sink.sentence, { ...sink.vars, field, label: sinkText(t, sink) });
export const placeOf = (file: string, line: number | null | undefined) => (line ? `${file}:${line}` : file);

// One line per (source field, sink kind, sink label): every code place the value reaches it, without repeats.
export interface FlowGroup { key: string; field: string; kind: string; label: SinkLabel; places: string[] }

export function groupFlows(findings: readonly Pick<PrivacyTrace, 'source' | 'sink'>[]): FlowGroup[] {
  const groups = new Map<string, FlowGroup & { at: [string, number][] }>();
  for (const { source, sink } of findings) {
    const name = sinkLabel(sink);
    const key = JSON.stringify([source.field, sink.kind, name.key]);
    const group = groups.get(key) ?? { key, field: source.field, kind: sink.kind, label: name, places: [], at: [] };
    groups.set(key, group);
    if (!group.at.some(([file, line]) => file === sink.file && line === sink.line)) group.at.push([sink.file, sink.line]);
  }
  const rank = (kind: string) => (KIND_ORDER.includes(kind) ? KIND_ORDER.indexOf(kind) : KIND_ORDER.length);
  return [...groups.values()]
    .map(({ at, ...group }) => ({
      ...group,
      places: at.sort((a, b) => a[0].localeCompare(b[0]) || a[1] - b[1]).map(([file, line]) => placeOf(file, line)),
    }))
    .sort((a, b) => a.field.localeCompare(b.field) || rank(a.kind) - rank(b.kind) || a.label.key.localeCompare(b.label.key));
}
