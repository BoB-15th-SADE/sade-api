import type { ClientOrigin, FlowNode } from '../../api/types';
import { clientScope } from '../../flow/grouping';
import { KeyValue, KeyValueList } from '../../components/section';
import { Hint, NoValue } from '../../components/values';
import { useT } from '../../i18n/i18n';
import { PanelList } from './panel-list';

const REASON: Record<ClientOrigin['reasons'][number], string> = {
  ambiguous_partner: 'Several Partner names match.',
  untraced_ingress_estimate: 'Estimated from incoming requests after subtracting observed service calls.',
  missing_or_invalid_ip: 'Some source IPs are missing or invalid.',
  settings_unavailable: 'Historical settings are unavailable.',
  legacy_input: 'Legacy aggregate, scope unseparated.',
  incomplete_ip_counts: 'Some IP attribution was not retained.',
};

export function OriginFacts({ node, details = false }: { node: FlowNode; details?: boolean }) {
  const t = useT();
  const origin = node.client_origin;
  const legacy = clientScope(node) === 'legacy';
  const count = legacy ? null : origin?.ip_count;
  if (!details) return <KeyValue label={t('Known retained IPs')}>
    {count === null || count === undefined ? <NoValue why="Distinct IP total is unknown; preview size is not a total." /> : count.toLocaleString('en-US')}
    {!legacy && origin && !origin.complete && <span className="ml-2 text-[12px] text-muted-foreground">{t('Partial IP attribution')}</span>}
  </KeyValue>;
  const reasons = origin?.reasons.filter(reason => !(legacy && reason === 'legacy_input')) ?? [];
  if (!legacy && origin?.complete && origin.ips_truncated === false && !reasons.length) return null;
  return <>
    <KeyValue label={t('IP attribution')}><Hint hint={t('Completeness describes the supplied IP aggregation, not all traffic.')}>
      <span>{t(legacy ? 'Legacy aggregate, scope unseparated.' : origin?.complete ? 'Complete IP attribution' : 'Partial IP attribution')}</span>
    </Hint></KeyValue>
    <KeyValue label={t('IP preview')}><span className="flex flex-col gap-1 text-[13px]">
      <span>{t('{n} provided IPs', { n: new Set(node.ips).size })}</span>
      <span className="text-muted-foreground">{t(legacy || origin?.ips_truncated == null ? 'Preview completeness unknown.' : origin.ips_truncated ? 'Sampled IP preview.' : 'All retained IPs provided.')}</span>
      {reasons.length ? <span>{reasons.map(reason => t(REASON[reason])).join(' ')}</span> : null}
    </span></KeyValue>
  </>;
}

export function OriginSettings({ origin }: { origin: ClientOrigin }) {
  const t = useT();
  return <>
    <KeyValueList><KeyValue label={t('Settings snapshot')}>
      {origin.settings_version === null ? <NoValue why="Settings snapshot version unavailable." /> : origin.settings_version.toLocaleString('en-US')}
    </KeyValue></KeyValueList>
    {origin.scope === 'partner' && <PanelList title="Matched Partner ranges" items={origin.partner_cidrs} keyOf={cidr => cidr} searchText={cidr => cidr}>
      {cidr => <span className="font-mono">{cidr}</span>}
    </PanelList>}
  </>;
}
