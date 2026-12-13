import type { CheckFinding } from '../../api/types';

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
export function groupCheckMessage(template: string, label: string, findings: CheckFinding[]): string {
  const out: string[] = [];
  for (const [i, line] of renumber(template).split('\n').entries()) {
    if (i === 0) out.push(`[API 보안 조치 요청] ${label} 대상 API ${findings.length}건`);
    else if (line.includes('{evidence}')) {
      // The same evidence for every API is written once, above a plain list of the APIs.
      const same = findings.every(f => f.evidence === findings[0]!.evidence);
      out.push(same ? line.replace('{evidence}', findings[0]!.evidence) : line.replace('{evidence}', '').trimEnd());
      if (same) out.push('- 대상 API:');
      for (const f of findings) out.push(same ? `  - ${f.method} ${f.path}` : `  - ${apiLine(f)}: ${f.evidence}`);
    } else out.push(line);
  }
  return out.join('\n');
}
