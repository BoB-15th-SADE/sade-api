// The fake GET /apis/export (#119): the same columns and words as the backend (services/inventory_csv.py).
import { SOURCES, type ApiDetail } from '../api/types';

export type Lang = 'en' | 'ko';
export const COLUMNS: [string, string][] = [
  ['Method', '메서드'], ['API', 'API'], ['Service', '서비스'], ['Code', '코드'], ['Spec', 'Spec'], ['Log', '로그'],
  ['Base URL', 'Base URL'], ['Access Scope', '접근 범위'], ['Access Scope Evidence', '접근 범위 근거'],
  ['State', '상태'], ['Spec Differences', 'Spec 차이'], ['Calls', '호출 수'], ['First Seen', '최초 확인'],
  ['Last Seen', '최근 확인'], ['Status Codes', '상태 코드'], ['Sensitive Data', '민감정보'], ['Gateway', '게이트웨이'],
  ['External Paths', '외부 경로'], ['Server', '서버'], ['Handler', '핸들러'], ['Code Location', '코드 위치'],
  ['Priority', '우선순위'], ['Priority Status', '우선순위 평가 상태'], ['Priority Reasons', '우선순위 근거'], ['Priority Rule Version', '우선순위 규칙 버전'],
];
const DASH = '—';
const words = <K extends string>(pairs: Record<K, [string, string]>) => (lang: Lang, key: K) => pairs[key]?.[lang === 'en' ? 0 : 1] ?? key;
// State (12-06): Shadow or Zombie as the list shows them (the backend's inventory_csv.state_word), the dash for neither.
const STATE = (a: ApiDetail) => (a.state.value === 'shadow' ? 'Shadow' : a.state.value === 'zombie' ? 'Zombie' : '—');
const ACCESS_SCOPE = words({ public: ['Public', '공개'], partner: ['Partner', '파트너'], internal: ['Internal', '내부'], unknown: [DASH, DASH] });
const BASE_FROM = words({ settings: ['Settings', '설정'], log: ['Logs', '로그'], code_route: ['Gateway route', '게이트웨이 라우트'], spec: ['Spec servers', 'Spec 서버 주소'] });
const EXPOSURE_FROM = words({
  log_ip: ['source IPs of this API in logs', '로그의 API 출발지 IP'],
  log_service: ['source IPs of the service in logs', '로그의 서비스 출발지 IP'],
  code_route: ['gateway routes in code', '코드의 게이트웨이 라우트'],
  settings_gateway: ['gateway rules in settings', '설정의 게이트웨이 규칙'],
  spec_servers: ['server addresses in the spec', 'Spec의 서버 주소'],
  spec_x_internal: ['x-internal in the spec', 'Spec의 x-internal'],
});
const PATH_FROM = words({
  log: ['Seen in logs before the gateway', '게이트웨이 앞단 로그에서 확인'],
  code_route: ['Gateway route in code', '코드의 게이트웨이 라우트'],
  settings_gateway: ['Gateway rule in settings', '설정의 게이트웨이 규칙'],
});
const BOM = String.fromCharCode(0xfeff);
const CRLF = String.fromCharCode(13, 10);
const num = (n: number) => n.toLocaleString('en-US');

function time(iso: string | null | undefined, offset: number): string {
  if (!iso) return '';
  return new Date(Date.parse(iso) + offset * 60_000).toISOString().slice(0, 16).replace('T', ' ');
}

export function cells(a: ApiDetail, lang: Lang, offset: number): string[] {
  const ko = lang === 'ko';
  const assessment = a.priority?.assessment;
  const reasons = assessment
    ? assessment.applied_rules.map(rule => rule === 'V4_MATRIX'
        ? `V4_MATRIX (${assessment.impact} × ${assessment.reachability} → ${assessment.matrix_rank})` : rule)
    : a.priority?.reasons.map(reason => reason.code) ?? ['LEGACY_PRIORITY_MISSING'];
  const baseUrls = a.base_urls
    .map(b => `${b.url} (${BASE_FROM(lang, b.from)}${b.calls === null ? '' : ', ' + (ko ? `호출 ${num(b.calls)}회` : `${num(b.calls)} calls`)})`)
    .join('; ');
  const evidence = [
    ...a.exposure_from.map(e => EXPOSURE_FROM(lang, e)),
    ...(a.exposure === 'partner' ? [ko ? '파트너 주소에서만 호출됨' : 'called only from partner addresses'] : []),
  ].join(', ');
  const gateway = a.gateway_bypass === null ? DASH : a.gateway_bypass ? (ko ? '우회' : 'Bypasses Gateway') : ko ? '경유' : 'Via Gateway';
  const codes = Object.entries(a.usage.status_counts ?? {})
    .sort(([x], [y]) => x.localeCompare(y))
    .map(([c, n]) => `${c} (${num(n)})`)
    .join(', ');
  return [
    a.method, a.path_template, a.service,
    ...SOURCES.map(s => (a.sources[s] ? '✓' : '')),
    baseUrls, ACCESS_SCOPE(lang, a.access_scope ?? 'unknown'), evidence, STATE(a), a.mismatch ? String(a.mismatch.length) : '',
    String(a.usage.calls ?? 0), time(a.usage.first_seen, offset), time(a.usage.last_seen, offset), codes,
    a.sensitive_labels.join(', '), gateway,
    a.external_paths.map(x => `${x.path} (${PATH_FROM(lang, x.from)})`).join('; '),
    a.hosts.join('; '), a.code?.handler ?? '',
    a.code?.file ? (a.code.line === null ? a.code.file : `${a.code.file}:${a.code.line}`) : '',
    a.priority?.grade ?? (a.priority?.assessment ? DASH : ''), a.priority?.status ?? 'unassessed',
    reasons.join('; '),
    a.priority?.rule_version ?? '',
  ];
}

const quote = (value: string) => {
  const v = /^[=+\-@\t\r]/.test(value) ? "'" + value : value;
  return /[",\r\n]/.test(v) ? `"${v.replaceAll('"', '""')}"` : v;
};

export function inventoryCsv(rows: ApiDetail[], lang: Lang, offset: number): string {
  const lines = [COLUMNS.map(c => c[lang === 'en' ? 0 : 1]), ...rows.map(a => cells(a, lang, offset))];
  return BOM + lines.map(l => l.map(quote).join(',') + CRLF).join('');
}
