// The Summary and Priority sheets of the fake workbook: the same columns and words as the backend
// (services/inventory_priority.py).
import type { ApiDetail, ApiPriority } from '../api/types';
import type { Lang } from './inventoryCsv';

type Pair = [string, string];
const pick = (lang: Lang, pair: Pair) => pair[lang === 'en' ? 0 : 1];

export const PRIORITY_COLUMNS: Pair[] = [
  ['Priority', '우선순위'], ['API', 'API'], ['Service', '서비스'], ['Why this grade', '이 등급인 이유'],
  ['Highest possible', '최대 가능 등급'], ['Missing data', '빠진 자료'], ['Found in', '수집원'],
  ['Access Scope', '접근 범위'], ['Sensitive Data', '민감정보'], ['Spec Status', 'Spec 등록'],
  ['Calls (not in grade)', '호출 수 (등급 미반영)'],
];
export const PRIORITY_SHEET: Record<Lang, string> = { en: 'Priority', ko: '우선순위' };
export const SUMMARY_SHEET: Record<Lang, string> = { en: 'Summary', ko: '요약' };
const DASH = '—';
export const ORDER = ['P1', 'P2', 'P3', 'P4'];
const UNASSESSED: Pair = ['Unassessed', '미평가'];
const REANALYSE: Pair = ['No assessment in this result. Reanalysis is required.', '이 결과에는 우선순위 평가가 없음. 다시 분석 필요'];
const NOT_JUDGED: Pair = ['Not enough data to judge', '판정할 자료 부족'];
const SOURCES: Record<string, Pair> = { code: ['Code', '코드'], spec: ['Spec', 'Spec'], log: ['Log', '로그'] };
const STATUS: Record<string, Pair> = { documented: ['Documented', '등록됨'], not_in_spec: ['Undocumented', 'Spec 누락'], shadow: ['Shadow', 'Shadow'], unknown: ['No Spec', 'Spec 없음'] };
const EXTERNAL: Record<string, Pair> = { public: ['Public', '외부 노출'], none: ['Internal', '내부'], unknown: [DASH, DASH] };
const MEANING: Record<string, Pair> = {
  P1: ['Sensitive data or a credential seen leaving over an unsafe path', '민감정보나 자격증명이 위험한 경로로 전달되는 것이 관측됨'],
  P2: ['Risk conditions overlap, e.g. sensitive data + external access', '위험 조건이 겹침 (예: 민감정보 + 외부 접근)'],
  P3: ['One risk condition: sensitive data, external access, auth conflict or consistency', '위험 조건 하나 (민감정보, 외부 접근, 인증 충돌, 정합성 중 하나)'],
  P4: ['Every condition checked and none found', '모든 조건을 확인했고 해당 없음'],
  unassessed: ['Not enough data to judge yet', '아직 판정할 자료가 부족함'],
};
const RULES: Record<string, Pair> = {
  P1_EXTERNAL_HTTP_SENSITIVE: ['Sensitive data sent over external HTTP (seen in logs)', '외부 HTTP 구간으로 민감정보가 전달됨 (로그로 확인)'],
  P1_URL_LONG_CREDENTIAL: ['A password or long-lived credential sent in the URL (seen in logs)', 'URL에 비밀번호/장기 자격증명이 실려 전달됨 (로그로 확인)'],
  P2_SENSITIVE_EXTERNAL: ['Handles sensitive data and is reached from outside', '민감정보를 다루고 외부에서 접근됨'],
  P2_URL_CREDENTIAL: ['A credential goes in the URL path or query', 'URL 경로/쿼리에 자격증명이 들어감'],
  P2_PUBLIC_ANON_WRITE: ['Anyone can change data without signing in', '로그인 없이 누구나 데이터를 바꿀 수 있음'],
  P2_AUTH_CONFLICT: ['Code and spec disagree on auth, with sensitive data or external access', '코드와 명세의 인증 선언이 다르고, 민감정보나 외부 접근이 있음'],
  P3_SENSITIVE: ['Handles sensitive data', '민감정보를 다룸'],
  P3_EXTERNAL: ['Reached from outside', '외부에서 접근됨'],
  P3_AUTH_CONFLICT: ['Code and spec disagree on auth', '코드와 명세의 인증 선언이 다름'],
  P3_MAINTENANCE: ['Not in the spec, a Shadow API, or fields differ from the spec', '명세에 없거나(Shadow 포함) 명세와 필드가 다름'],
  P4_EVALUATED_NEGATIVE: ['Every condition checked and none found', '모든 조건을 확인했고 해당 없음'],
};
type Key = 'S' | 'E' | 'U' | 'O' | 'H' | 'D' | 'M';
const KEYS: Key[] = ['S', 'E', 'U', 'O', 'H', 'D', 'M'];
const TAGS: Record<Key, Pair> = {
  S: ['Bodies', '요청/응답 본문'], E: ['Client IPs', '클라이언트 IP'], U: ['Path/query', '요청 경로/쿼리'], O: ['url.scheme', 'url.scheme'],
  H: ['OpenAPI spec', 'OpenAPI 명세'], D: ['OpenAPI spec', 'OpenAPI 명세'], M: ['Auth declarations', '인증 선언'],
};
const WHERE: Record<Key, Pair> = {
  S: ['Request/response bodies in logs, or a code scan', '로그의 요청/응답 본문 또는 코드 스캔'], E: ['Client IPs in logs', '로그의 클라이언트 IP'],
  U: ['Request path and query in logs', '로그의 요청 경로/쿼리'], O: ['Map url.scheme in the log mapping', '로그 매핑에 url.scheme 연결'],
  H: ['Connect an OpenAPI spec', 'OpenAPI 명세 연결'], D: ['Connect an OpenAPI spec', 'OpenAPI 명세 연결'],
  M: ['Auth declarations in code or spec', '코드 또는 명세의 인증 선언'],
};
export const SUMMARY_WORDS: Record<string, Pair> = {
  title: ['API management priority', 'API 관리 우선순위 요약'], grade: ['Grade', '등급'], meaning: ['Meaning', '뜻'], apis: ['APIs', 'API 수'],
  total: ['Total', '합계'], data: ['Missing data', '빠진 자료'], where: ['Where to add it', '채우는 방법'],
  none: ['Nothing is missing that could change a grade.', '등급을 바꿀 수 있는 빠진 자료 없음'],
  helps: ['API count: APIs whose grade could be decided or go higher with this data.', 'API 수: 이 자료가 있으면 등급이 정해지거나 올라갈 수 있는 API 수'],
  highest: ['Highest possible: the grade the API could reach once the missing data comes in. A dash means the grade is final.',
    '최대 가능 등급: 빠진 자료가 채워졌을 때 올라갈 수 있는 가장 높은 등급. 빈칸(—)이면 지금 등급이 확정'],
  calls: ['Calls are shown for reference only. They never change a grade.', '호출 수는 참고용이며 등급에 반영하지 않음'],
};

// The stored ladder on known-true items: 1 to 3, or 5 when no rung is met (P4 needs every item known).
const ladder = (v: Record<string, boolean>) => v.O ? 1 : (v.S && v.E) || v.U || v.M || (v.H && (v.S || v.E)) ? 2 : v.S || v.E || v.H || v.D ? 3 : 5;

// The best grade an unknown item could still reach, and the unknown items that could raise it.
export function raisers(p: ApiPriority | null | undefined): [number | null, Key[]] {
  if (!p || p.rule_version === null) return [null, []];
  const signals = p.signals as unknown as Record<string, boolean | null>;
  const known = Object.fromEntries(Object.entries(signals).map(([k, v]) => [k, v === true]));
  const now = p.grade ? ORDER.indexOf(p.grade) + 1 : 5;
  let best = now;
  const keys = KEYS.filter(key => {
    if (signals[key] !== null) return false;
    const world = { ...known, [key]: true, ...(key === 'U' || key === 'O' ? { S: true } : {}), ...(key === 'M' ? { E: true } : {}) };
    const reach = ladder(world);
    if (reach < now) best = Math.min(best, reach);
    return reach < now;
  });
  return [keys.length ? best : null, keys];
}

export const needs = (p: ApiPriority | null | undefined, lang: Lang) => [...new Set(raisers(p)[1].map(k => pick(lang, TAGS[k])))];

// By grade, P1 first and unassessed last; the list's order is kept inside a grade.
export const byGrade = (rows: ApiDetail[]) => rows.map((a, i) => ({ a, i })).sort((x, y) => {
  const rank = (a: ApiDetail) => { const n = ORDER.indexOf(a.priority?.grade ?? ''); return n < 0 ? ORDER.length : n; };
  return rank(x.a) - rank(y.a) || x.i - y.i;
}).map(x => x.a);

export function priorityCells(a: ApiDetail, lang: Lang): string[] {
  const p = a.priority;
  const legacy = !p || p.rule_version === null;
  const why = (p?.matched_rules ?? []).map(r => (RULES[r] ? pick(lang, RULES[r]) : r)).join(', ');
  const [best] = raisers(p);
  return [
    p?.grade ?? pick(lang, UNASSESSED),
    `${a.method} ${a.path_template}`.trim(), a.service,
    why || pick(lang, legacy ? REANALYSE : NOT_JUDGED),
    best && best <= 4 ? ORDER[best - 1]! : DASH,
    needs(p, lang).join(', ') || DASH,
    (['code', 'spec', 'log'] as const).filter(s => a.sources[s]).map(s => pick(lang, SOURCES[s]!)).join(', '),
    pick(lang, EXTERNAL[a.external ?? 'unknown'] ?? [DASH, DASH]), a.sensitive_labels.join(', '),
    STATUS[a.status ?? 'unknown'] ? pick(lang, STATUS[a.status ?? 'unknown']!) : '', String(a.usage.calls ?? 0),
  ];
}

// Counts per grade, and per missing data the number of APIs it could change, most first.
export function summary(rows: ApiDetail[], lang: Lang) {
  const grades = new Map<string, number>();
  const data = new Map<string, number>();
  for (const a of rows) {
    const g = a.priority?.grade ?? 'unassessed';
    grades.set(g, (grades.get(g) ?? 0) + 1);
    for (const tag of needs(a.priority, lang)) data.set(tag, (data.get(tag) ?? 0) + 1);
  }
  const where = new Map(KEYS.map(k => [pick(lang, TAGS[k]), pick(lang, WHERE[k])]));
  return {
    grades: [...ORDER, 'unassessed'].map(g => [g === 'unassessed' ? pick(lang, UNASSESSED) : g, pick(lang, MEANING[g]!), grades.get(g) ?? 0] as const),
    total: rows.length,
    data: [...data].sort(([a, x], [b, y]) => y - x || (a < b ? -1 : a > b ? 1 : 0)).map(([tag, n]) => [tag, where.get(tag)!, n] as const),
  };
}
