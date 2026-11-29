export type PassiveSampleInput = {
  status: string;
  transport: 'https' | 'http' | 'unknown';
  headers: string;
};

type PassiveSample = {
  status: number;
  transport: PassiveSampleInput['transport'];
  headers: ReadonlyMap<string, readonly string[]>;
  hasHeaders: boolean;
};

type PassiveStatus = 'pass' | 'review' | 'inconclusive' | 'not-applicable';
type Assessment = { status: PassiveStatus; evidenceKo: string; evidenceEn: string };
export type PassiveResult = Assessment & { id: string };

type ParseResult = { ok: true; sample: PassiveSample } |
  { ok: false; field: 'status' | 'headers'; messageKo: string; messageEn: string };

const supportedHeaders = new Set([
  'access-control-allow-origin', 'access-control-allow-credentials',
  'content-type', 'x-content-type-options', 'content-security-policy',
  'content-security-policy-report-only', 'x-frame-options', 'strict-transport-security',
  'server', 'x-powered-by', 'allow',
]);
const headerLine = /^([!#$%&'*+.^_`|~0-9A-Za-z-]+):[ \t]*([^\u0000-\u0008\u000a-\u001f\u007f]*)$/;
const mimeType = /^([!#$%&'*+.^_`|~0-9A-Za-z-]+\/[!#$%&'*+.^_`|~0-9A-Za-z-]+)(?:[ \t]*;|$)/;
const maxHeaderLength = 32 * 1024;

export function parsePassiveSample(input: PassiveSampleInput): ParseResult {
  const statusText = input.status.trim();
  if (!/^[1-5][0-9]{2}$/.test(statusText)) return {
    ok: false, field: 'status', messageKo: 'HTTP 상태 코드를 100~599 사이로 입력하세요.',
    messageEn: 'Enter an HTTP status code from 100 to 599.',
  };
  if (input.headers.length > maxHeaderLength) return {
    ok: false, field: 'headers', messageKo: '응답 헤더는 최대 32,768자까지 입력할 수 있어요.',
    messageEn: 'Enter no more than 32,768 characters of response headers.',
  };

  const lines = input.headers.replace(/\r\n/g, '\n').split('\n');
  const firstLine = lines.findIndex(line => line.trim() !== '');
  const firstText = lines[firstLine]?.trim();
  const statusLine = firstText?.match(/^HTTP\/\d(?:\.\d)?[ \t]+([1-5]\d{2})(?:[ \t]+[^\r\n]*)?$/i);
  if (statusLine && statusLine[1] !== statusText) return {
    ok: false, field: 'status', messageKo: '입력한 상태 코드와 붙여 넣은 응답의 상태 줄이 서로 달라요.',
    messageEn: 'The supplied status code disagrees with the pasted response status line.',
  };

  const headers = new Map<string, string[]>();
  let hasHeaders = false;
  let reachedEnd = false;
  for (const [index, line] of lines.entries()) {
    if (index === firstLine && statusLine) continue;
    if (!line.trim()) {
      if (hasHeaders || (statusLine && index > firstLine)) reachedEnd = true;
      continue;
    }
    const match = !reachedEnd && line.match(headerLine);
    if (!match) return {
      ok: false, field: 'headers', messageKo: `${index + 1}번째 줄에는 ‘헤더 이름: 값’ 형식의 응답 헤더를 넣어 주세요. 본문은 입력하지 않아요.`,
      messageEn: `Line ${index + 1} must be a response header in “Name: value” form. Omit the response body.`,
    };
    hasHeaders = true;
    const name = match[1]!.toLowerCase();
    if (!supportedHeaders.has(name)) continue;
    const value = match[2]!.trim();
    const values = headers.get(name);
    if (values) values.push(value);
    else headers.set(name, [value]);
  }
  return { ok: true, sample: { status: Number(statusText), transport: input.transport, headers, hasHeaders } };
}

function outcome(status: PassiveStatus, evidenceKo: string, evidenceEn: string): Assessment {
  return { status, evidenceKo, evidenceEn };
}

const noEvidence = outcome('inconclusive', '수집한 응답 헤더가 필요해요.', 'Captured response headers are needed.');

function values(sample: PassiveSample, key: string): readonly string[] {
  return sample.headers.get(key) ?? [];
}

function noBody(sample: PassiveSample): boolean {
  return sample.status < 200 || [204, 205, 304].includes(sample.status);
}

function mediaType(sample: PassiveSample): string | undefined {
  const types = values(sample, 'content-type');
  if (types.length !== 1) return undefined;
  return mimeType.exec(types[0]!)?.[1]?.toLowerCase();
}

function browserDocument(sample: PassiveSample): Assessment | undefined {
  if (noBody(sample)) return outcome('not-applicable', '이 상태 코드에는 브라우저 문서 본문이 없어요.',
    'This status code does not carry a browser document body.');
  if (sample.status >= 300 && sample.status < 400) return outcome('inconclusive',
    '이동 응답이에요. 최종 문서의 응답 헤더를 확인하세요.', 'Review the final document response after the redirect.');
  const type = mediaType(sample);
  if (!type) return outcome('inconclusive', '유효한 Content-Type이 있어야 브라우저 문서인지 판단할 수 있어요.',
    'A valid Content-Type is needed to identify a browser document.');
  if (!['text/html', 'application/xhtml+xml'].includes(type)) return outcome('not-applicable',
    '이 점검은 HTML과 XHTML 문서 응답에 적용돼요.', 'This check applies to HTML and XHTML document responses.');
}

function corsOrigin(sample: PassiveSample): Assessment {
  const origins = values(sample, 'access-control-allow-origin');
  if (!origins.length) return outcome('inconclusive', '이 응답에 출처 허용 헤더가 없어요. 다른 출처에 대한 서버 동작은 판단할 수 없어요.',
    'No Access-Control-Allow-Origin was observed. Behavior for other origins remains unknown.');
  if (origins.length > 1 || origins[0]!.includes(',')) return outcome('review',
    '한 응답에 출처 허용 값이 여러 개 있어요. 헤더를 설정하는 프록시와 앱을 확인하세요.',
    'Multiple allow-origin values were observed. Review the proxy and application header settings.');
  if (origins[0] === '*') return outcome('review', '모든 출처를 허용하는 와일드카드가 관측됐어요. 공개가 의도된 응답인지 확인하세요.',
    'A wildcard origin was observed. Confirm whether the response is intended to be public.');
  if (origins[0] === 'null') return outcome('review', 'null 출처에 대한 허용 값이 관측됐어요. 필요한 정책인지 확인하세요.',
    'An explicit null origin was observed. Confirm whether allowing opaque origins is required.');
  return outcome('inconclusive', '헤더 한 건만으로 승인된 출처인지, 요청에 따라 출처가 바뀌는지 판단할 수 없어요.',
    'A single observed header cannot establish the allowlist or whether the origin varies with the request.');
}

function corsCredentials(sample: PassiveSample): Assessment {
  const creds = values(sample, 'access-control-allow-credentials');
  if (!creds.length) return outcome('pass', '이 응답에는 자격 증명 공유를 켜는 헤더가 관측되지 않았어요.',
    'This sample did not advertise cross-origin credential sharing.');
  if (creds.length !== 1 || creds[0] !== 'true') return outcome('review',
    '자격 증명 공유 헤더의 값이나 개수가 표준 형식과 달라요.',
    'The value or multiplicity of Access-Control-Allow-Credentials is nonstandard.');
  const allowedOrigin = values(sample, 'access-control-allow-origin');
  if (allowedOrigin.length === 1 && allowedOrigin[0] === '*') return outcome('review',
    '와일드카드 출처와 자격 증명 공유가 함께 관측됐어요. 브라우저는 이 조합으로 자격 증명이 포함된 응답 공유를 허용하지 않아요.',
    'Wildcard origin and credential sharing appear together. Browsers reject credentialed sharing with this combination.');
  if (!allowedOrigin.length) return outcome('inconclusive',
    '자격 증명 공유 헤더가 있지만 출처 허용 헤더가 관측되지 않았어요.',
    'A credential-sharing header was present without an observed allow-origin header.');
  return outcome('review', '자격 증명 공유가 설정돼 있어요. 출처 허용 목록을 확인하세요.',
    'Credential sharing is configured. Confirm that the origin allowlist is appropriate.');
}

function contentType(sample: PassiveSample): Assessment {
  if (noBody(sample)) return outcome('not-applicable', '이 상태 코드에는 응답 본문이 없어요.', 'This status code does not carry a response body.');
  if (mediaType(sample)) return outcome('pass', '이 응답에 형식을 선언하는 Content-Type이 있어요.',
    'This sample declares a media type in Content-Type.');
  return outcome('review', '이 응답에 유효한 Content-Type이 하나로 선언되지 않았어요.',
    'This sample did not contain a single valid Content-Type declaration.');
}

function contentTypeOptions(sample: PassiveSample): Assessment {
  const option = values(sample, 'x-content-type-options');
  if (option.length === 1 && option[0]!.toLowerCase() === 'nosniff') return outcome('pass',
    '이 응답에 nosniff가 한 번 선언돼 있어요.', 'This sample contains a single nosniff declaration.');
  return outcome('review', '이 응답에서 하나의 nosniff 선언을 확인하지 못했어요.',
    'A single nosniff declaration was not observed in this sample.');
}

function policies(sample: PassiveSample): string[][] {
  return values(sample, 'content-security-policy').flatMap(header => header.split(','))
    .map(policy => policy.split(';').map(directive => directive.trim()).filter(Boolean));
}

function csp(sample: PassiveSample): Assessment {
  const scope = browserDocument(sample);
  if (scope) return scope;
  const hasContentDirective = policies(sample).some(policy => policy.some(directive =>
    /^(?:(?:default|img|connect|font|media|object|frame|worker|child|manifest)-src|(?:script|style)-src(?:-elem|-attr)?)\s+\S/i.test(directive)));
  if (hasContentDirective) return outcome('pass', '적용형 CSP에서 리소스 관련 지시문이 관측됐어요. 지시문의 적절성은 따로 확인하세요.',
    'A resource directive was observed in an enforcing CSP header. Review its policy separately.');
  if (values(sample, 'content-security-policy-report-only').some(Boolean)) return outcome('review',
    '보고 전용 CSP가 관측됐어요. 적용형 CSP의 리소스 지시문을 확인하세요.',
    'Report-only CSP was observed. Review the resource directives in the enforcing policy.');
  return outcome('review', '적용형 CSP에서 리소스 관련 지시문을 확인하지 못했어요.',
    'No resource directive was observed in an enforcing CSP header.');
}

function frameProtection(sample: PassiveSample): Assessment {
  const scope = browserDocument(sample);
  if (scope) return scope;
  const ancestors = policies(sample).map(policy => policy.find(directive => /^frame-ancestors(?:\s|$)/i.test(directive)))
    .filter((directive): directive is string => directive !== undefined);
  if (ancestors.length) {
    if (ancestors.some(directive => /^frame-ancestors\s+'(?:none|self)'$/i.test(directive))) return outcome('pass',
      '적용형 CSP에서 프레임을 차단하거나 동일 출처로 제한하는 지시문이 관측됐어요.',
      'An enforcing CSP frame-ancestors directive blocks framing or limits it to the same origin.');
    return outcome('review', '적용형 CSP에서 프레임 허용 지시문이 관측됐어요. 허용 범위를 확인하세요.',
      'An enforcing frame-ancestors directive was observed. Review its allowed ancestors.');
  }
  const frames = values(sample, 'x-frame-options');
  if (frames.length === 1 && /^(deny|sameorigin)$/i.test(frames[0]!)) return outcome('pass',
    '이 응답에 프레임 사용을 제한하는 X-Frame-Options가 관측됐어요.',
    'A restrictive X-Frame-Options value was observed.');
  return outcome('review', '이 응답에서 프레임 사용을 제한하는 헤더를 확인하지 못했어요.',
    'No restrictive framing header was observed in this sample.');
}

function hsts(sample: PassiveSample): Assessment {
  if (sample.transport === 'unknown') return outcome('inconclusive', 'HTTPS에서 수집한 응답인지 지정하세요.',
    'Specify whether the response was captured over HTTPS.');
  if (sample.transport === 'http') return outcome('not-applicable', '브라우저는 HTTP에서 받은 HSTS 헤더를 적용하지 않아요. HTTPS 응답을 확인하세요.',
    'Browsers ignore HSTS over HTTP. Review a response captured over HTTPS.');
  const fields = values(sample, 'strict-transport-security');
  const directives = fields[0]?.split(';').map(part => part.trim()) ?? [];
  const maxAge = directives.filter(directive => /^max-age(?:\s|=|$)/i.test(directive));
  const parsed = maxAge[0]?.match(/^max-age\s*=\s*(?:"(\d+)"|(\d+))$/i);
  if (fields.length === 1 && maxAge.length === 1 && /[1-9]/.test(parsed?.[1] ?? parsed?.[2] ?? '')) return outcome('pass',
    'HTTPS 응답에서 0보다 큰 HSTS max-age가 하나 관측됐어요.',
    'The HTTPS sample contains one positive HSTS max-age.');
  return outcome('review', 'HTTPS 응답에서 0보다 큰 HSTS max-age를 확인하지 못했어요.',
    'A single positive HSTS max-age was not observed in this HTTPS sample.');
}

function serverVersion(sample: PassiveSample): Assessment {
  const banners = [...values(sample, 'server'), ...values(sample, 'x-powered-by')];
  if (banners.some(banner => /(?:\/[0-9]+(?:\.[0-9]+)*|[ \t][vV]?[0-9]+(?:\.[0-9]+)+)\b/.test(banner))) return outcome('review',
    'Server 또는 X-Powered-By에 버전 형식의 정보가 관측됐어요.',
    'A version-like value was observed in Server or X-Powered-By.');
  return outcome('pass', '이 응답의 Server 및 X-Powered-By에서 버전 형식의 값이 관측되지 않았어요.',
    'No version-like value was observed in Server or X-Powered-By in this sample.');
}

function advertisedMethods(sample: PassiveSample): Assessment {
  const methods = values(sample, 'allow').join(',').split(',').map(method => method.trim()).filter(Boolean);
  if (methods.some(method => /^(TRACE|TRACK)$/i.test(method))) return outcome('review',
    'Allow 헤더에 TRACE 또는 TRACK이 표시돼 있어요. 게이트웨이의 허용 메서드를 확인하세요.',
    'TRACE or TRACK was advertised in Allow. Review the gateway method policy.');
  if (!methods.length) return outcome('inconclusive', 'Allow 헤더에 허용 메서드가 관측되지 않았어요.',
    'No methods were observed in an Allow header.');
  return outcome('pass', '이 응답의 Allow 목록에 TRACE 또는 TRACK이 표시되지 않았어요.',
    'TRACE and TRACK were not advertised in this sample’s Allow header.');
}

type PassiveCheck = {
  id: string;
  labelKo: string;
  labelEn: string;
  assess: (sample: PassiveSample) => Assessment;
};

const checkGroups: readonly {
  id: string; labelKo: string; labelEn: string; checks: readonly PassiveCheck[];
}[] = [
  { id: 'cors', labelKo: '교차 출처 리소스 공유', labelEn: 'Cross-Origin Resource Sharing', checks: [
    { id: 'cors-origin', labelKo: '출처 허용 정책', labelEn: 'Allowed-origin policy', assess: corsOrigin },
    { id: 'cors-credentials', labelKo: '자격 증명 공유', labelEn: 'Credential sharing', assess: corsCredentials },
  ] },
  { id: 'http-headers', labelKo: 'HTTP 헤더 설정', labelEn: 'HTTP headers', checks: [
    { id: 'content-type', labelKo: '콘텐츠 타입 선언', labelEn: 'Content-Type declaration', assess: contentType },
    { id: 'content-type-options', labelKo: '콘텐츠 타입 추측 제한', labelEn: 'Content sniffing protection', assess: contentTypeOptions },
    { id: 'csp', labelKo: '콘텐츠 보안 정책', labelEn: 'Content Security Policy', assess: csp },
    { id: 'frame-protection', labelKo: '프레임 사용 제한', labelEn: 'Frame embedding restrictions', assess: frameProtection },
    { id: 'hsts', labelKo: 'HTTPS 강제 정책', labelEn: 'HTTP Strict Transport Security', assess: hsts },
  ] },
  { id: 'version-disclosure', labelKo: '서버 버전 노출', labelEn: 'Server version disclosure', checks: [
    { id: 'server-version', labelKo: '버전 정보 노출', labelEn: 'Version information disclosure', assess: serverVersion },
  ] },
  { id: 'http-methods', labelKo: 'HTTP 메서드', labelEn: 'HTTP methods', checks: [
    { id: 'advertised-methods', labelKo: '공개된 진단용 메서드', labelEn: 'Advertised diagnostic methods', assess: advertisedMethods },
  ] },
];

export const passiveCategories = checkGroups.map(({ checks, ...category }) => ({
  ...category,
  checks: checks.map(({ id, labelKo, labelEn }) => ({ id, labelKo, labelEn })),
}));

export function evaluatePassiveChecks(sample: PassiveSample, ids: readonly string[]): PassiveResult[] {
  const requested = new Set(ids);
  return checkGroups.flatMap(group => group.checks)
    .filter(check => requested.has(check.id))
    .map(check => ({ id: check.id, ...(sample.hasHeaders ? check.assess(sample) : noEvidence) }));
}
