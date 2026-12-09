import { describe, expect, it } from 'vitest';
import type { PrivacySink, PrivacyTrace } from '../../api/types';
import { localize, type Lang } from '../../i18n/i18n';
import { engineOf, flowSentence, groupFlows, particles, sinkLabel, sinkText } from './privacy-flow';

const tr = (lang: Lang) => (en: string, vars?: Record<string, string | number>) => localize(lang, en, vars);
const say = (lang: Lang, sink: PrivacySink) => sinkText(tr(lang), sinkLabel(sink));
const sentence = (lang: Lang, sink: PrivacySink, field = 'email') => flowSentence(tr(lang), field, sinkLabel(sink));
const at = { file: 'src/app.ts', line: 1 };

describe('sinkLabel', () => {
  it.each([
    [{ kind: 'database', operation: 'read', repository: 'drizzle', table: 'user' }, 'DB user 테이블 조회', 'Read from DB table user'],
    [{ kind: 'database', operation: 'write', repository: 'prisma.user', table: 'user' }, 'DB user 테이블 저장', 'Write to DB table user'],
    [{ kind: 'database', operation: 'read', repository: 'redis' }, 'Redis 조회', 'Read from Redis'],
    [{ kind: 'database', operation: 'write', repository: 'ioredis' }, 'Redis 저장', 'Write to Redis'],
    [{ kind: 'database', operation: 'write', repository: 'mongoose', table: 'users' }, 'MongoDB users 테이블 저장', 'Write to MongoDB table users'],
    [{ kind: 'database', operation: 'write', repository: 'pg', table: 'orders' }, 'PostgreSQL orders 테이블 저장', 'Write to PostgreSQL table orders'],
    // An ORM whose connection the code worker found to be one engine (address unknown): that engine.
    [{ kind: 'database', operation: 'read', repository: 'drizzle', table: 'user', system: 'postgresql' }, 'PostgreSQL user 테이블 조회', 'Read from PostgreSQL table user'],
    [{ kind: 'database', operation: 'write', repository: 'prisma.user', table: 'user', system: 'sqlite' }, 'SQLite user 테이블 저장', 'Write to SQLite table user'],
    [{ kind: 'database', operation: 'write', repository: 'UserRepository', table: 'users', database: 'app-db', system: 'mysql' },
      'MySQL (app-db) users 테이블 저장', 'Write to MySQL (app-db) table users'],
    // A kind this screen has no name for: the client decides, as before.
    [{ kind: 'database', operation: 'read', repository: 'drizzle', table: 'user', system: 'singlestore' }, 'DB user 테이블 조회', 'Read from DB table user'],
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
    expect(engineOf('postgresql')).toBe('PostgreSQL');
    expect(engineOf('sqlite')).toBe('SQLite');
    expect(engineOf(null)).toBeNull();
  });

  it('marks a guess and keeps it apart from a confirmed sink', () => {
    const guessed = sinkLabel({ ...at, kind: 'database', guessed: true });
    const confirmed = sinkLabel({ ...at, kind: 'database' });
    expect(guessed.guessed).toBe(true);
    expect(guessed.key).not.toBe(confirmed.key);
  });
});

describe('flowSentence', () => {
  it.each([
    [{ kind: 'database', operation: 'read', repository: 'drizzle', table: 'user' },
      'email로 DB user 테이블 조회', 'Look up DB table user by email'],
    [{ kind: 'database', operation: 'read', repository: 'redis' }, 'email로 Redis 조회', 'Look up Redis by email'],
    [{ kind: 'database', operation: 'write', repository: 'pg', table: 'orders' },
      'email을 PostgreSQL orders 테이블에 저장', 'Store email in PostgreSQL table orders'],
    [{ kind: 'database', operation: 'write', repository: 'pg', table: 'inquiry', column: 'contact_email' },
      'email을 PostgreSQL inquiry.contact_email 컬럼에 저장', 'Store email in PostgreSQL column inquiry.contact_email'],
    [{ kind: 'database', operation: 'write', repository: 'ioredis' }, 'email을 Redis에 저장', 'Store email in Redis'],
    [{ kind: 'database', operation: 'read', repository: 'drizzle', table: 'user', system: 'postgresql' },
      'email로 PostgreSQL user 테이블 조회', 'Look up PostgreSQL table user by email'],
    [{ kind: 'database', operation: 'write', repository: 'redis', system: 'redis' }, 'email을 Redis에 저장', 'Store email in Redis'],
    [{ kind: 'http', method: 'SMTP', call: 'sendMail', library: 'nodemailer' },
      'email로 메일 전송 (SMTP, nodemailer)', 'Send email with email (SMTP, nodemailer)'],
    [{ kind: 'http', method: 'SMTP' }, 'email로 메일 전송 (SMTP)', 'Send email with email (SMTP)'],
    [{ kind: 'http', method: 'POST', target: 'api.example.com' },
      'email을 외부로 전송 (POST api.example.com)', 'Send email outside (POST api.example.com)'],
    [{ kind: 'http' }, 'email을 외부로 전송', 'Send email outside'],
    [{ kind: 'log', call: 'this.log?.info' }, 'email을 로그에 기록 (this.log.info)', 'Write email to the log (this.log.info)'],
    [{ kind: 'log' }, 'email을 로그에 기록', 'Write email to the log'],
    [{ kind: 'response' }, 'email을 응답으로 반환', 'Return email in the response'],
    // A kind this screen does not know yet.
    [{ kind: 'queue' }, 'email 값 → queue', 'email → queue'],
  ] as const)('says %o', (sink, ko, en) => {
    expect(sentence('ko', { ...at, ...sink } as PrivacySink)).toBe(ko);
    expect(sentence('en', { ...at, ...sink } as PrivacySink)).toBe(en);
  });

  it.each([
    // Hangul: the final consonant decides (none or ㄹ: 로; none: 를).
    ['이메일', '로', '을'], ['전화번호', '로', '를'], ['주소', '로', '를'], ['계좌번호', '로', '를'], ['생년월일', '로', '을'],
    ['휴대폰', '으로', '을'],
    // Latin endings read one way.
    ['email', '로', '을'], ['phone', '으로', '을'], ['name', '으로', '을'], ['x_token', '으로', '을'], ['mobile', '로', '을'],
    ['phoneNumber', '로', '를'], ['data', '로', '를'], ['user.key', '로', '를'], ['SSN', '으로', '을'],
  ])('puts %s before its particles', (field, ro, eul) => {
    expect(particles(field)).toEqual({ ro, eul });
  });

  it.each(['userId', 'address', 'ip', 'password', 'address2', 'items[]'])('does not guess the sound of %s and says 값', field => {
    expect(particles(field)).toBeNull();
    const store = { ...at, kind: 'database', operation: 'write', repository: 'redis' } as const;
    expect(sentence('ko', store, field)).toBe(`${field} 값을 Redis에 저장`);
    expect(sentence('ko', { ...store, operation: 'read' }, field)).toBe(`${field} 값으로 Redis 조회`);
  });

  it('chooses the particles from the field, not the sink', () => {
    expect(sentence('ko', { ...at, kind: 'log' }, 'phone')).toBe('phone을 로그에 기록');
    expect(sentence('ko', { ...at, kind: 'http', method: 'SMTP' }, '주소')).toBe('주소로 메일 전송 (SMTP)');
    expect(sentence('ko', { ...at, kind: 'response' }, '전화번호')).toBe('전화번호를 응답으로 반환');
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
