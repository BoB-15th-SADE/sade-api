import type { AccessScopeEvidence, ApiDetail, AuthFinding, SourceLocation } from '../../api/types';
import { FileCode2, Fingerprint } from 'lucide-react';
import { useT } from '../../i18n/i18n';
import { accessScopeLook } from '../inventory/display';

const DISPOSITION: Record<string, string> = {
  forward: 'Configured forwarding', local: 'Handled by the gateway', blocked: 'Blocked at the gateway',
  overridden: 'Overridden by another gateway rule', unknown: 'Unverified',
};
const SCOPE_REASON = new Map([
  ['api_reached', 'Reached the API'],
  ['api_access_unverified', 'API access unconfirmed'],
  ['gateway_blocked', 'Blocked at the gateway'],
  ['overridden_by_gateway_rule', 'Overridden by another gateway rule'],
  ['gateway deny all', 'Gateway rule denies all requests'],
  ['handled by gateway', 'Handled by the gateway'],
  ['more specific forwarding rule', 'A more specific forwarding rule takes precedence'],
  ['forwarding candidate', 'Forwarding candidate'],
  ['deployment target not confirmed', 'Deployment target unconfirmed'],
  ['applicable environment unknown', 'Applicable environment unknown'],
  ['virtual host unresolved', 'Virtual host unresolved'],
  ['host-dependent virtual servers', 'Route depends on the virtual host'],
  ['gateway access conditions require verification', 'Gateway access conditions need verification'],
  ['declared role edge', 'Gateway declared as an external entry'],
  ['declared role internal', 'Gateway declared as internal'],
  ['internal gateway in this environment', 'Internal gateway in this environment'],
  ['declared public entry', 'Public entry declared in configuration'],
  ['gateway entry scope unknown', 'Gateway entry scope unknown'],
]);
const AUTH_CONDITION = new Map([
  ['authorization_header', 'Authorization header read'],
  ['request_cookie', 'Request cookie read'],
  ['request_signature', 'Invalid request signatures are rejected in code'],
  ['credential_branch_skipped', 'Code skips a credential handling branch'],
  ['credential_presence_only', 'Only the presence of a credential is enforced; its validity is unverified'],
  ['token_verification', 'The token is verified in code'],
]);
export const AUTH_MODE: Record<string, string> = {
  optional: 'Optional authentication', required: 'Authentication required',
  anonymous: 'Anonymous access declared', unknown: 'Unverified',
  credential_read: 'Credential read', credential_check: 'Credential check',
  '401': '401 branch', '403': '403 branch',
};

export function evidenceLocation(source: SourceLocation | null | undefined): string | null {
  return source?.file ? source.file + (source.line != null ? ':' + source.line : '') : null;
}

export function AccessScopeEvidenceList({ entries }: { entries: AccessScopeEvidence[] }) {
  const t = useT();
  return <details className="mt-1">
    <summary className="cursor-pointer text-[13px] text-primary-text">{t('Access scope evidence')}</summary>
    <ul className="mt-1 grid list-none gap-1 p-0 text-[13px] text-muted-foreground">
      {entries.map((item, i) => {
        const source = t(item.source === 'code' ? 'Code' : 'Log');
        const location = evidenceLocation(item.location);
        const disposition = item.source === 'log' && item.disposition === 'forward' && item.state === 'confirmed'
          ? 'Reached the API' : DISPOSITION[item.disposition] ?? 'Unverified';
        const dispositionLabel = t(disposition);
        const knownReason = SCOPE_REASON.get(item.reason);
        const status = /^gateway return ([1-5]\d{2})$/.exec(item.reason)?.[1];
        const reason = status ? t('Gateway configured to return HTTP {status}', { status })
          : knownReason ? t(knownReason) : item.reason;
        return <li key={i} className="border-t border-line pt-1">
          <div>{dispositionLabel}
            {item.scope && <> / {t(accessScopeLook(item.scope).text)}</>}
            {item.environment && <> / <code>{item.environment}</code></>}
            {item.state === 'candidate' && <> / {t('Routing candidate')}</>}
            {item.state === 'unresolved' && <> / {t('Unverified')}</>}
          </div>
          {item.host && <code>{item.host}</code>}
          {(source || location || item.input_ref || item.pointer) && <div>{[source, location, item.input_ref, item.pointer].filter(Boolean).join(' / ')}</div>}
          {item.status != null && <div>{t('Response status')}: {item.status}
            {item.response_from === 'app' && <> / {t('Application response')}</>}
            {item.response_from === 'gateway' && <> / {t('Gateway response')}</>}
          </div>}
          {reason && reason !== dispositionLabel && <div>{reason}</div>}
        </li>;
      })}
    </ul>
  </details>;
}

function Finding({ value }: { value: AuthFinding }) {
  const t = useT();
  const location = evidenceLocation('source' in value ? value.source : value);
  return <li className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1 px-3 py-1.5">
    <span className="min-w-0">{'kind' in value ? t(AUTH_MODE[value.kind] ?? value.kind) : <>
    {value.name}{value.values.length > 0 && <> <code>{value.values.join(', ')}</code></>}
    </>}</span>
    {location && <span className="inline-flex min-w-0 max-w-full items-baseline gap-1.5 text-muted-foreground">
      <FileCode2 aria-hidden="true" className="size-3.5 shrink-0 self-center" />
      <code className="min-w-0 text-xs text-foreground">{location}</code>
    </span>}
  </li>;
}

export function AuthEvidence({ evidence }: { evidence: NonNullable<ApiDetail['auth_evidence']> }) {
  const t = useT();
  const conditions = evidence.conditions.map(condition => {
    const label = AUTH_CONDITION.get(condition);
    return label ? t(label) : condition;
  });
  return <div className="grid max-w-2xl gap-3 [overflow-wrap:anywhere]">
    <div className="flex flex-wrap items-baseline gap-x-4 gap-y-2">
      <span className="inline-flex items-center gap-1.5 font-semibold">
        <Fingerprint aria-hidden="true" className="size-4 shrink-0 text-primary-text" />{t(AUTH_MODE[evidence.mode] ?? evidence.mode)}
      </span>
      {conditions.length > 0 && <p className="min-w-0 text-sm"><span className="mr-1.5 text-muted-foreground">{t('Conditions')}</span>{conditions.join(', ')}</p>}
    </div>
    {([
      ['Authentication declarations', evidence.declarations],
      ['Authentication checks found in code', evidence.checks],
    ] as const).map(([label, findings]) => findings.length > 0 && (
      <div key={label} className="overflow-hidden rounded-md border border-line">
        <p className="border-b border-line bg-sunk px-3 py-1.5 text-sm font-semibold">{t(label)}</p>
        <ul aria-label={t(label)} className="m-0 list-none divide-y divide-line bg-card p-0 text-sm">{findings.map((value, i) => <Finding key={i} value={value} />)}</ul>
      </div>
    ))}
  </div>;
}
