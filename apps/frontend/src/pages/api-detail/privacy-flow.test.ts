import { describe, expect, it } from 'vitest';
import type { PrivacySink, PrivacyTrace } from '../../api/types';
import { localize, type Lang } from '../../i18n/i18n';
import { engineOf, groupFlows, sinkLabel, sinkText } from './privacy-flow';

const say = (lang: Lang, sink: PrivacySink) => sinkText((en, vars) => localize(lang, en, vars), sinkLabel(sink));
const at = { file: 'src/app.ts', line: 1 };

describe('sinkLabel', () => {
  it.each([
    [{ kind: 'database', operation: 'read', repository: 'drizzle', table: 'user' }, 'DB user 테이블 조회', 'Read from DB table user'],
    [{ kind: 'database', operation: 'write', repository: 'prisma.user', table: 'user' }, 'DB user 테이블 저장', 'Write to DB table user'],
    [{ kind: 'database', operation: 'read', repository: 'redis' }, 'Redis 조회', 'Read from Redis'],
    [{ kind: 'database', operation: 'write', repository: 'ioredis' }, 'Redis 저장', 'Write to Redis'],
    [{ kind: 'database', operation: 'write', repository: 'mongoose', table: 'users' }, 'MongoDB users 테이블 저장', 'Write to MongoDB table users'],
    [{ kind: 'database', operation: 'write', repository: 'pg', table: 'orders' }, 'PostgreSQL orders 테이블 저장', 'Write to PostgreSQL table orders'],
    [{ kind: 'database', operation: 'write', repository: 'UserRepository', table: 'users', database: 'app-db' },
      'DB (app-db) users 테이블 저장', 'Write to DB (app-db) table users'],
    // The database name repeats the engine: said once.
    [{ kind: 'database', operation: 'write', repository: 'redis', database: 'redis' }, 'Redis 저장', 'Write to Redis'],
    // Nothing known: today's words, shorter.
    [{ kind: 'database' }, 'DB 저장', 'Write to DB'],
    [{ kind: 'database', call: 'save', guessed: true }, 'DB 저장', 'Write to DB'],
    [{ kind: 'http', method: 'SMTP', call: 'sendMail', library: 'nodemailer' }, '메일 발송 (SMTP, nodemailer)', 'Email sent (SMTP, nodemailer)'],
    [{ kind: 'http', method: 'POST', call: 'send', library: '@sendgrid/mail' }, '메일 발송 (@sendgrid/mail)', 'Email sent (@sendgrid/mail)'],
    [{ kind: 'http', method: 'POST', path: '/v1/refunds', target: 'api.example.com' }, '외부 HTTP 호출 (POST api.example.com)', 'Outbound HTTP call (POST api.example.com)'],
    [{ kind: 'http', method: 'get', library: 'axios' }, '외부 HTTP 호출 (GET axios)', 'Outbound HTTP call (GET axios)'],
    [{ kind: 'http' }, '외부 HTTP 호출', 'Outbound HTTP call'],
    [{ kind: 'log', call: 'this.log?.info' }, '로그 (this.log.info)', 'Log (this.log.info)'],
    [{ kind: 'log' }, '로그', 'Log message'],
    [{ kind: 'response' }, 'API 응답', 'API response'],
  ] as const)('names %o', (sink, ko, en) => {
    expect(say('ko', { ...at, ...sink })).toBe(ko);
    expect(say('en', { ...at, ...sink })).toBe(en);
  });

  it('names an engine only when the client belongs to one', () => {
    for (const orm of ['drizzle', 'prisma', 'typeorm', 'sequelize', 'knex', 'kysely', 'Repository', 'UserRepository', 'DB'])
      expect(engineOf(orm)).toBeNull();
    expect(engineOf('redis')).toBe('Redis');
    expect(engineOf('mysql2')).toBe('MySQL');
    expect(engineOf(null)).toBeNull();
  });

  it('marks a guess and keeps it apart from a confirmed sink', () => {
    const guessed = sinkLabel({ ...at, kind: 'database', guessed: true });
    const confirmed = sinkLabel({ ...at, kind: 'database' });
    expect(guessed.guessed).toBe(true);
    expect(guessed.key).not.toBe(confirmed.key);
  });
});

describe('groupFlows', () => {
  const source = { field: 'email', file: 'src/modules/auth/routes.ts', line: 18, types: ['email'] };
  const trace = (sink: Omit<PrivacySink, 'line'> & { line: number }): PrivacyTrace => ({ source, sink, via: [] });
  const kv = 'src/lib/kv/index.ts';
  const mail = 'src/lib/mail/index.ts';
  // One API's 15 findings: 5 places the email goes.
  const findings: PrivacyTrace[] = [
    trace({ kind: 'database', operation: 'read', repository: 'drizzle', table: 'user', file: 'src/modules/auth/routes.ts', line: 23, function: '(anonymous)' }),
    trace({ kind: 'database', operation: 'read', repository: 'drizzle', table: 'user', file: 'src/modules/auth/routes.ts', line: 41, function: '(anonymous)' }),
    trace({ kind: 'database', operation: 'read', repository: 'drizzle', table: 'user', file: 'src/modules/auth/service.ts', line: 12, function: 'find' }),
    trace({ kind: 'database', operation: 'read', repository: 'redis', file: kv, line: 73, function: 'get' }),
    trace({ kind: 'database', operation: 'read', repository: 'redis', file: kv, line: 88, function: 'ttl' }),
    ...[79, 95, 102, 110, 118, 126].map(line => trace({ kind: 'database', operation: 'write', repository: 'redis', file: kv, line, function: 'setNx' })),
    trace({ kind: 'http', method: 'SMTP', call: 'sendMail', library: 'nodemailer', file: mail, line: 63, function: 'SmtpMailer.send' }),
    trace({ kind: 'http', method: 'SMTP', call: 'sendMail', library: 'nodemailer', file: mail, line: 91, function: 'SmtpMailer.sendLater' }),
    trace({ kind: 'log', call: 'this.log?.info', file: mail, line: 68, function: 'SmtpMailer.send' }),
    trace({ kind: 'log', call: 'this.log?.info', file: mail, line: 96, function: 'SmtpMailer.sendLater' }),
  ];
  const text = (lang: Lang) => groupFlows(findings).map(g =>
    `${g.field} → ${sinkText((en, vars) => localize(lang, en, vars), g.label)}, ${g.places.length} @ ${g.places[0]}`);

  it('turns 15 findings into 5 lines, one per place the value goes, in a fixed order', () => {
    expect(findings).toHaveLength(15);
    expect(text('ko')).toEqual([
      'email → DB user 테이블 조회, 3 @ src/modules/auth/routes.ts:23',
      'email → Redis 조회, 2 @ src/lib/kv/index.ts:73',
      'email → Redis 저장, 6 @ src/lib/kv/index.ts:79',
      'email → 메일 발송 (SMTP, nodemailer), 2 @ src/lib/mail/index.ts:63',
      'email → 로그 (this.log.info), 2 @ src/lib/mail/index.ts:68',
    ]);
    // Any input order gives the same lines, and the same lines in English.
    expect(groupFlows([...findings].reverse())).toEqual(groupFlows(findings));
    expect(text('en')[2]).toBe('email → Write to Redis, 6 @ src/lib/kv/index.ts:79');
  });

  it('lists every place once, in file and line order', () => {
    const redis = groupFlows(findings).find(g => g.label.key.startsWith('Write to {db}'))!;
    expect(redis.places).toEqual([79, 95, 102, 110, 118, 126].map(line => `${kv}:${line}`));
    // The same sink reached from two source lines is one place.
    const twice = groupFlows([findings[3]!, { ...findings[3]!, source: { ...source, line: 30 } }]);
    expect(twice).toHaveLength(1);
    expect(twice[0]!.places).toEqual([`${kv}:73`]);
  });

  it('keeps fields and sink kinds apart', () => {
    const phone = { ...findings[0]!, source: { ...source, field: 'phone' } };
    const groups = groupFlows([phone, findings[0]!, { source, sink: { kind: 'response', file: 'src/modules/auth/routes.ts', line: 50 }, via: [] }]);
    expect(groups.map(g => [g.field, g.kind])).toEqual([['email', 'response'], ['email', 'database'], ['phone', 'database']]);
  });
});
