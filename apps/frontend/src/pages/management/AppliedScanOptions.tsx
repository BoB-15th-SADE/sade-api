import { Link } from 'react-router';
import type { ScanDetail } from '../../api/management';
import { useT } from '../../i18n/i18n';
import { Note } from './shared';

export function AppliedScanOptions({ detail, hasRoutes, onClose }: { detail: ScanDetail; hasRoutes: boolean; onClose: () => void }) {
  const t = useT();
  const gateways = detail.routing_gateways ?? [];
  const results = detail.profile_results ?? [];
  const unapplied = detail.unapplied_profile_services ?? [];
  if (!hasRoutes && !detail.routing_source && !gateways.length && !results.length && !unapplied.length) return null;
  const routingLabels = { request: 'Scan option', repository: 'Repository declaration', automatic: 'Automatic discovery' } as const;
  return <section className="grid gap-2 border-t pt-3 text-sm" aria-label={t('Applied scan options')}>
    <div className="flex flex-wrap items-center justify-between gap-2"><h3 className="font-semibold">{t('Applied scan options')}</h3>
      {hasRoutes && <Link className="text-primary-text underline" onClick={onClose}
        to={'/code?tab=routes&scan_id=' + encodeURIComponent(detail.scan_id)}>{t('View route map')}</Link>}</div>
    {detail.routing_source && <p>{t('Gateway configuration')}: {t(routingLabels[detail.routing_source])}
      {detail.routing_file && <code className="ml-2 [overflow-wrap:anywhere]">{detail.routing_file}</code>}</p>}
    {gateways.map((gateway, i) => <div key={i} className="grid gap-1 rounded border px-3 py-2">
      <div><strong>{gateway.name}</strong> <code className="text-xs text-muted-foreground">{gateway.kind}</code></div>
      <div>{t('Gateway environment')}: <code>{gateway.env ?? t('Unconfirmed')}</code></div>
      <ul aria-label={t('Gateway configuration files')} className="max-h-32 overflow-auto [overflow-wrap:anywhere] font-mono text-xs text-muted-foreground">{gateway.files.map((file, n) =>
        <li key={n}>{file}</li>)}</ul>
    </div>)}
    {results.map((result, i) => <div key={i} className="grid gap-1 rounded border px-3 py-2">
      <div className="flex flex-wrap items-center gap-x-2"><strong>{result.service ?? t('Unknown service')}</strong><code className="text-xs">{result.module}</code></div>
      {result.requested_profiles != null && <div>{t('Requested profiles')}: <code>{result.requested_profiles.join(' → ') || '—'}</code></div>}
      <div>{t('Active profiles')}: <code>{result.profiles.join(' → ') || (result.unknown ? t('Unconfirmed') : t('None'))}</code>
        {result.unknown && result.profiles.length > 0 && <span className="ml-2 text-muted-foreground">{t('Additional profiles unconfirmed')}</span>}</div>
      {!!result.sources.length && <ul className="[overflow-wrap:anywhere] font-mono text-xs text-muted-foreground">{result.sources.map((source, n) =>
        <li key={n}>{source.file}{source.line != null && ':' + source.line}</li>)}</ul>}
    </div>)}
    {unapplied.length > 0 && <Note>{t('Requested profiles could not be applied to these services')}: {unapplied.join(', ')}</Note>}
  </section>;
}
