import { Link } from 'react-router';
import type { UnresolvedDatabaseEvidence } from '../../api/types';
import { useT } from '../../i18n/i18n';
import { PanelHead } from './panel';
import { PanelList } from './panel-list';

const OPERATION: Record<string, string> = { read: 'Read', write: 'Write', read_write: 'Read and Write' };
const ENTRY_LABEL = { startup: 'Server startup entry', scheduled: 'Scheduled task entry' } as const;

export function UnresolvedDatabasePanel({ source, service, runId, count, evidence, partial, onClose }: {
  source: string; service?: string; runId: string; count: number; evidence: UnresolvedDatabaseEvidence[];
  partial: boolean; onClose: () => void;
}) {
  const t = useT();
  const reasonLabel = (reason: string) => reason === 'database_destination_unresolved'
    ? t('Database destination could not be determined') : reason;
  return <>
    <PanelHead kicker={source} title={t('Unresolved database')} onClose={onClose} />
    <div className="space-y-1 px-5 py-3 text-[14px]">
      <p className="font-medium">{t('{n} unresolved code relationships', { n: count })}</p>
      <p className="text-muted-foreground">{t('Database calls observed in logs: unknown')}</p>
      {partial && <p className="text-muted-foreground">{t('Some database targets are resolved. The relationships below remain unresolved.')}</p>}
    </div>
    <PanelList title="Unresolved database evidence" items={evidence.map((row, i) => ({ row, i }))}
      keyOf={({ i }) => String(i)} searchText={({ row }) => [
        row.method, row.path, row.operation, ...row.tables, row.file, row.reason, reasonLabel(row.reason),
        row.entry_origin && t(ENTRY_LABEL[row.entry_origin.kind]), row.entry_origin?.source.file,
        row.conditional_call && t('Conditional call candidate'), row.after_response && t('Runs after the response'),
      ].filter(Boolean).join(' ')}>
      {({ row }) => {
        const endpoint = [row.method, row.path].filter(Boolean).join(' ');
        const origin = row.entry_origin;
        const search = new URLSearchParams({ run_id: runId, ...(service ? { service } : {}),
          ...(row.method ? { method: row.method } : {}), ...(row.path ? { q: row.path } : {}) });
        return <div className="space-y-1 border-t border-line py-2 [overflow-wrap:anywhere]">
          {row.path ? <Link className="font-mono text-primary-text underline" to={`/inventory?${search}`}>{endpoint}</Link>
            : !origin && <p>{t('Related API unconfirmed')}</p>}
          {origin && <p>{t(ENTRY_LABEL[origin.kind])}
            {origin.source.file && <> <code>{origin.source.file}{origin.source.line != null ? ':' + origin.source.line : ''}</code></>}
          </p>}
          {row.conditional_call && <p className="text-muted-foreground">{t('Conditional call candidate')}</p>}
          {row.after_response && <p className="text-muted-foreground">{t('Runs after the response')}</p>}
          <p>{t(row.operation ? OPERATION[row.operation] ?? row.operation : 'Operation unknown')}</p>
          {row.tables.length > 0 && <p>{t('Tables')}: <code>{row.tables.join(', ')}</code></p>}
          {row.file && <p><code>{row.file}{row.line != null ? ':' + row.line : ''}</code></p>}
          {row.reason && <p className="text-muted-foreground">{reasonLabel(row.reason)}</p>}
          {row.count > 1 && <p>{t('{n} code relationships', { n: row.count })}</p>}
        </div>;
      }}
    </PanelList>
  </>;
}
