// Score (the former Findings screen) reads plain Korean throughout: column titles, filters, sort, group levels,
// severity, status and category values, the detail panel and its Security Check Summary. The shared dictionary
// keeps many of these English for the other screens (ko-glossary.md), so <LangScope words={SCORE_KO}> puts these
// first for everything the screen renders; words no other screen keeps English live in ko.extra.json.
// The menu name Score stays English, like every menu name.
// Category names follow the backend's policy_catalog.ko.yaml, so the policy names it sends in Korean match.
export const SCORE_KO: Readonly<Record<string, string>> = {
  // Saved views
  'Saved View': '저장된 보기',
  'All Open Findings by Severity': '심각도순 열린 탐지 결과',
  'Sensitive Data': '민감정보 노출',
  'Exposed Endpoints': '노출된 엔드포인트',
  'Data Egress': '외부 데이터 전송',
  Custom: '사용자 지정',
  // Columns, filters and group levels
  Severity: '심각도',
  Module: '분류',
  'Detection Time': '탐지 시각',
  'Triggered On': '탐지 대상',
  Status: '상태',
  'Response Codes': '응답 코드',
  Policy: '정책',
  // The Type group level is the policy.
  Type: '정책',
  'Group by': '묶음 기준',
  'Add group': '묶음 추가',
  // Table, pages and states
  Findings: '탐지 결과',
  findings: '탐지 결과',
  'Findings pages': '탐지 결과 페이지',
  'Next page': '다음 페이지',
  'Sample data': '샘플 데이터',
  // Severity values
  Critical: '심각',
  High: '높음',
  Medium: '중간',
  Low: '낮음',
  Info: '정보',
  // Status values
  Open: '열림',
  Acknowledged: '확인됨',
  Resolved: '해결됨',
  // Categories (Module)
  'Authentication & Access': '인증과 접근',
  'Sensitive Data Exposure': '민감정보 노출',
  'Inventory Management': 'API 자산 관리',
  'Exposed Admin / Debug / Config': '관리자, 디버그, 설정 노출',
  'Security Headers & Cookies': '보안 헤더와 쿠키',
  'Rate Limiting & Availability': '요청 제한과 가용성',
  // Detail panel
  'Finding details': '탐지 결과 상세',
  Details: '상세',
  Evidence: '근거',
  'Last Seen': '최근 확인',
  'What Happened': '탐지 내용',
  "Why That's a Problem": '문제가 되는 이유',
  'What You Should Do': '조치 방법',
  'OWASP tag': 'OWASP 분류',
  Copied: '복사됨',
  // Security Check Summary
  'Checks passed': '통과한 점검',
  'Security checks': '보안 점검 목록',
  'Check pages': '점검 페이지',
  'Not applicable': '해당 없음',
};
