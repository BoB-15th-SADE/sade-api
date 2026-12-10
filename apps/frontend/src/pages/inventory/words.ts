// Inventory reads plain words in Korean (11-11, issue #148): column titles, filter names, source tags, and the
// values in cells, badges, filter menus and the count row. The shared dictionary keeps many of these English for
// the other screens (ko-glossary.md), so Inventory (and the API panel and details opened from it) looks here first.
// English-only terms stay English: API, Base URL, Spec, Shadow (the industry term "Shadow API"), HTTP methods.
import { useLang, type T } from '../../i18n/i18n';

export const INVENTORY_KO: Readonly<Record<string, string>> = {
  Service: '서비스',
  Source: '출처',
  Method: '메서드',
  'Access Scope': '접근 범위',
  Calls: '호출 수',
  'Log only': '로그에서만 발견',
  Code: '코드',
  Log: '로그',
  // Access Scope values
  Public: '외부 노출',
  Partner: '협력사',
  Internal: '내부',
  // Spec 등록 values
  Documented: '등록됨',
  // 11-11: Spec 누락 (the service has a spec, this API is not in it) vs Spec 없음 (no spec to compare with).
  Undocumented: 'Spec 누락',
  // State values stay English, like Shadow (12-06 meeting)
  Zombie: 'Zombie',
  'Service logs from {start} to {end}': '서비스 로그 관측 기간 {start} ~ {end}',
  'State varies by environment': '환경별 판정이 다릅니다',
  'Review the deployment evidence': '환경별 배포 근거를 확인하세요',
  'Insufficient scoped evidence': '서비스와 환경별 판정 근거 부족',
  'Evidence sources': '근거 출처',
  'Deployment unconfirmed': '배포 미확인',
  'Deployment registration': '배포 등록',
  'Absent from the deployment register': '배포 등록 목록에서 확인되지 않음',
  'Official spec scope unknown': '공식 명세 범위 미확인',
  'Collection window unknown': '관측 기간 미확인',
  'Partial collection': '일부 구간만 수집됨',
  'Invalid collection window': '관측 기간 오류',
  'Collection window too short': '최소 관측 기간 미달',
  'Call count unknown': '호출 수 미확인',
  'Registered in the deployment and missing from its official spec.': '배포에 등록된 API가 해당 환경의 공식 명세에서 누락됐습니다.',
  'No calls during the verified collection window for this deployment.': '해당 배포의 수집 범위를 확인한 기간 동안 호출이 없었습니다.',
  // Auth value
  Mismatch: '불일치',
  // Count row
  'Undocumented APIs': 'Spec 누락 API',
  'Public APIs': '외부 노출 API',
  'Sensitive APIs': '민감정보 API',
  // API panel
  Overview: '개요',
  'Sensitive Data': '민감정보',
  'First Seen': '최초 확인',
  'Last Seen': '최근 확인',
  Gateway: '게이트웨이',
  Server: '서버',
  // Where a field sits (Spec Match)
  Path: '경로',
  Cookie: '쿠키',
  'Reachable from outside (Public)': '외부에서 접근 가능',
};

// Korean sentences from the shared dictionary still say Gateway and Public; Inventory reads them in its own words.
// Product names such as Spring Cloud Gateway keep theirs.
export const inventoryWords = (ko: string): string =>
  ko
    .replace(/(?<!Cloud )Gateway/g, '게이트웨이')
    .replace(/ \(Public\)/g, '')
    .replace(/\bPublic\b/g, '외부 노출')
    // Where a Base URL came from: "Settings", "Logs, 호출 31,402회"
    .replace(/^Settings$/, '설정')
    .replace(/^Logs\b/, '로그');

// t() for Inventory: the words above in Korean, everything else through the shared dictionary.
export function useInventoryT(): T {
  const { lang, t } = useLang();
  return (en, vars) => {
    if (lang !== 'ko') return t(en, vars);
    return INVENTORY_KO[en] ?? inventoryWords(t(en, vars));
  };
}
