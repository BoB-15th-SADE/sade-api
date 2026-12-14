import type { CheckFinding, FrameworkCheck } from '../../api/types';

const apiLine = (f: CheckFinding) => `${f.method} ${f.path} (${f.service})`;

// The framework's copy text for one API: {method} {path} {service} {evidence} filled from SADE's finding.
export function checkMessage(template: string, f: CheckFinding): string {
  return template.replaceAll('{method}', f.method).replaceAll('{path}', f.path)
    .replaceAll('{service}', f.service).replaceAll('{evidence}', f.evidence);
}

// One message for every API that failed the check: the evidence line becomes a list of the APIs.
export function groupCheckMessage(template: string, check: FrameworkCheck, findings: CheckFinding[]): string {
  const out: string[] = [];
  for (const [i, line] of template.split('\n').entries()) {
    if (i === 0) out.push(`[API 보안 조치 요청] ${check.number} 대상 API ${findings.length}건`);
    else if (line.includes('{evidence}')) {
      out.push(line.replace('{evidence}', '').trimEnd());
      for (const f of findings) out.push(`  - ${apiLine(f)}: ${f.evidence}`);
    } else out.push(line);
  }
  return out.join('\n');
}
