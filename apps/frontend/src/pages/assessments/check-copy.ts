import type { CheckFinding, FrameworkCheck } from '../../api/types';

// The framework is chapter 3 of its book (3.1 ... 3.6). The screen numbers its six areas 1 to 6, so 3.2.5 shows
// as 2.5. Only the framework's own numbers change: a parenthesised cross reference like (3.2.3) and the number after
// "프레임워크"; ISMS-P and legal references (ISMS-P 3.2.1, 제6조 제3항) stay as they are.
export const shortNumber = (n: string) => n.replace(/^3\./, '');
export function renumber(text: string): string {
  return text.replace(/프레임워크 3\.(\d+(?:\.\d+)?)/g, '프레임워크 $1').replace(/\(3\.(\d+\.\d+)\)/g, '($1)');
}

const apiLine = (f: CheckFinding) => `${f.method} ${f.path} (${f.service})`;

// The framework's copy text for one API: {method} {path} {service} {evidence} filled from SADE's finding.
export function checkMessage(template: string, f: CheckFinding): string {
  return renumber(template).replaceAll('{method}', f.method).replaceAll('{path}', f.path)
    .replaceAll('{service}', f.service).replaceAll('{evidence}', f.evidence);
}

// One message for every API that failed the check: the evidence line becomes a list of the APIs.
export function groupCheckMessage(template: string, check: FrameworkCheck, findings: CheckFinding[]): string {
  const out: string[] = [];
  for (const [i, line] of renumber(template).split('\n').entries()) {
    if (i === 0) out.push(`[API 보안 조치 요청] ${shortNumber(check.number)} 대상 API ${findings.length}건`);
    else if (line.includes('{evidence}')) {
      out.push(line.replace('{evidence}', '').trimEnd());
      for (const f of findings) out.push(`  - ${apiLine(f)}: ${f.evidence}`);
    } else out.push(line);
  }
  return out.join('\n');
}
