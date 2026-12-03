import { priorityWords } from '../../components/priority-words';
import { LADDER_PRIORITY_VERSION, type ApiDetail, type ApiPriority } from '../../api/types';
import { matrixLabel, PriorityBadge, priorityReason } from '../../components/priority';
import { KeyValue, KeyValueList, Section, SectionBody } from '../../components/section';
import { useT, type T } from '../../i18n/i18n';
import { Hint, Time } from '../../components/values';

const sourceNames = { code: 'Code', spec: 'Spec', log: 'Log', mapping: 'Mapper' } as const;
const dataLevels = { high: 'High sensitivity', medium: 'Medium sensitivity', none: 'No sensitive data', unknown: 'Unconfirmed' } as const;
const basisNames = { observation: 'Observed', declaration: 'Source declaration', inference: 'Derived from evidence' } as const;

function demoEvidence(api: ApiDetail, input: string, t: T): string {
  const code = api.code;
  const site = code?.file ? [code.file, code.line].filter(Boolean).join(':') : '';
  switch (input) {
    case 'external_access_unconfirmed':
      return t(api.access_scope === 'internal' ? 'Internal traffic observed; no verified external route.' :
        'No external gateway or client observation matched this route.');
    case 'delivery_observation':
      return t(api.sources.log ? 'Traffic was seen without a qualified transport observation.' :
        'No request for this API in the observation window.');
    case 'code_authentication': {
      if (!code) return t('No handler source in this analysis.');
      const declarations = (code.access ?? []).map(a => a.name + '(' + (a.arguments ?? []).join(', ') + ')');
      return [declarations.join(', ') || t('No verified authentication check at the handler.'), site].filter(Boolean).join(' · ');
    }
    case 'db_write_unconfirmed':
      return !code ? t('No handler source in this analysis.') :
        [t('{n} database accesses linked to this handler; write coverage is incomplete.', { n: code.db_access.length }), site].filter(Boolean).join(' · ');
    case 'field_comparison':
      if (!api.sources.spec) return t('This operation is absent from the official specification.');
      if (!api.sources.code) return t('No handler source to compare with the official specification.');
      return t('Only part of the declared field schema could be compared.');
    case 'sensitive_field_coverage':
      return t('{n} fields listed; classification did not cover the entire operation.', { n: api.fields.length });
    case 'higher_impact_possible':
      return t('A sensitive field was identified; the remaining field or write coverage may change its impact.');
    default:
      return '';
  }
}

export function StoredPriorityDetails({ priority, demoApi }: { priority: ApiPriority; demoApi?: ApiDetail }) {
  const t = useT();
  const data = priority.assessment;
  const ladder = data && 'checks' in data ? data : null;
  if (!data || (priority.rule_version === LADDER_PRIORITY_VERSION) !== !!ladder) return <Section title={t('Decision')}><SectionBody>{t('Stored assessment data is invalid. Reanalysis is required.')}</SectionBody></Section>;
  const yesNo = (value: boolean | null) => t(value === null ? 'Unconfirmed' : value ? 'Yes' : 'No');
  const anonymous = (value: boolean | null) => t(value === null ? 'Unconfirmed' : value ? 'Anonymous allowed' : 'Anonymous access not allowed');
  const additional = data.applied_rules.filter(rule => rule !== 'V4_MATRIX');
  const window = priority.quality.log_window;
  const evidenceIds = new Set(data.evidence);
  const evidence = priority.evidence.filter(item => evidenceIds.has(item.id));
  const ruleRefs = (rule: string) => {
    const ids = priority.reasons.find(reason => reason.code === rule)?.evidence_ids;
    return ids?.length ? <code className="ml-2 text-[13px] text-muted-foreground">{ids.join(', ')}</code> : null;
  };
  return <div className="grid min-w-0 gap-6">
    <Section title={t('Decision')} aside={<span className="text-[13px] text-muted-foreground">{priority.rule_version}</span>}>
      <KeyValueList lined>
        <KeyValue label={t('Management Priority')}><PriorityBadge priority={priority} /></KeyValue>
        {ladder ? <>
          <KeyValue label={t('Data sensitivity')}>{t(dataLevels[ladder.data_level])}</KeyValue>
          <KeyValue label={t('Data and write impact')}>{t(priorityWords[ladder.impact]!)}</KeyValue>
          <KeyValue label={t('External reachability')}>{demoApi && ladder.reachability === 'unknown' ? demoEvidence(demoApi, 'external_access_unconfirmed', t) : t(ladder.reachability === 'unknown' ? 'Unconfirmed' : ladder.reachability === 'partner' ? 'Partner' : 'Public')}</KeyValue>
          <KeyValue label={<Hint hint={t('Sensitive request field traced to a DB write')}><span className="decoration-dotted underline underline-offset-4 decoration-input">{t('Sensitive DB write')}</span></Hint>}>{demoApi && ladder.sensitive_write === null && (data.sort.db_write === false || ladder.data_level === 'none')
            ? t('Not applicable to this check') : yesNo(ladder.sensitive_write)}</KeyValue>
          {priority.grade === 'P1' && <>
            <KeyValue label={t('Distinct delivery events')}>{ladder.sort.o_event_count ?? t('Unconfirmed')}</KeyValue>
            <KeyValue label={t('Latest delivery event')}>{ladder.sort.o_last_seen_at ? <Time value={ladder.sort.o_last_seen_at} why="Unconfirmed" /> : t('Unconfirmed')}</KeyValue>
          </>}
        </> : <KeyValue label={t('Impact × reachability')}><span>{matrixLabel(priority, t)}</span>{ruleRefs('V4_MATRIX')}</KeyValue>}
        {additional.length > 0 && <KeyValue label={t(ladder && priority.grade === 'P4' ? 'Follow-up checks' : 'Applied priority rules')}>
          {additional.map(rule => <p key={rule}><span>{priorityReason(priority, rule, t)}</span>{ruleRefs(rule)}</p>)}
        </KeyValue>}
        <KeyValue label={t('API-linked DB write')}>{demoApi && data.sort.db_write === null ? demoEvidence(demoApi, 'db_write_unconfirmed', t) : yesNo(data.sort.db_write)}</KeyValue>
        <KeyValue label={t('Sensitive response')}>{data.sensitive_response.map(source => t(source === 'observed' ? 'Observed in traffic' : ladder ? 'Declared in code or specification' : 'Declared in the contract')).join(', ') || (demoApi && ladder?.data_level === 'none' ? t('No sensitive data') : t('Unconfirmed'))}</KeyValue>
        <KeyValue label={t('Code authentication')}>{demoApi && data.code_anonymous === null ? demoEvidence(demoApi, 'code_authentication', t) : anonymous(data.code_anonymous)}</KeyValue>
        <KeyValue label={t('Specification authentication')}>{demoApi && !demoApi.sources.spec ? t('This operation is absent from the official specification.') : anonymous(data.spec_anonymous)}</KeyValue>
        {data.auth_conflict_direction && <KeyValue label={t('Authentication difference')}>
          {t(data.auth_conflict_direction === 'code_stricter' ? 'Code requires stronger authentication than the specification' : 'Specification requires stronger authentication than the code')}
        </KeyValue>}
        <KeyValue label={t('Missing specification registration')}>{yesNo(data.management.registration_gap)}</KeyValue>
        <KeyValue label={t('Field mismatch')}>{demoApi && data.management.field_mismatch === null ? demoEvidence(demoApi, 'field_comparison', t) : yesNo(data.management.field_mismatch)}</KeyValue>
      </KeyValueList>
    </Section>
    {ladder && <Section title={t('Checks in this assessment')}>
      <KeyValueList lined>{ladder.checks.map(item => <KeyValue key={item.code} label={t(priorityWords[item.code] ?? item.code)}>
        <span>{t(item.status === 'confirmed' ? 'Check completed' : item.status === 'not_applicable' ? 'Not applicable to this check' : 'Unconfirmed')}</span>
        <span className="ml-2 text-[13px] text-muted-foreground">{t(priorityWords[item.reason] ?? item.reason)}</span>
      </KeyValue>)}</KeyValueList>
    </Section>}
    <Section title={t('Evidence')}>
      {evidence.length > 0 ? <ul className="m-0 list-none divide-y divide-line p-0">
        {evidence.map(item => <li key={item.id} className="grid min-w-0 gap-1 px-5 py-3 text-[14px] [overflow-wrap:anywhere]">
          <div className="flex flex-wrap items-baseline gap-x-2"><strong>{t(sourceNames[item.source])}</strong>
            <span>{t(basisNames[item.kind])}</span>{item.type_id && <code>{item.type_id}</code>}
            {item.point && <span>{t(item.point.direction === 'request' ? 'Request field' : item.point.direction === 'response' ? 'Response field' : 'Unconfirmed')}</span>}
            {item.location && <code>{item.location}</code>}
          </div>
          <span>{t(priorityWords[item.code] ?? item.code)}{!item.code.endsWith('_HINT') && <> ({yesNo(item.value)})</>}</span>
          <code className="text-[13px] text-muted-foreground">{[item.id, item.input_ref, item.pointer, item.point?.id, item.request?.event_id].filter(Boolean).join(', ')}</code>
        </li>)}
      </ul> : <SectionBody>{t('No priority evidence recorded')}</SectionBody>}
    </Section>
    <Section title={t('Evaluation scope')}>
      <KeyValueList lined>
        <KeyValue label={t('Environment')}>{data.environment ?? t(demoApi ? 'No environment linked to this assessment.' : 'Unconfirmed')}</KeyValue>
        <KeyValue label={t('Deployment version')}>{data.deployment_version ?? t(demoApi ? 'No deployment version linked to this assessment.' : 'Unconfirmed')}</KeyValue>
        <KeyValue label={t('Observation window')}>{window.from || window.to ? <><Time value={window.from} why="Unconfirmed" /> ~ <Time value={window.to} why="Unconfirmed" /></> : t(demoApi ? 'No observation period recorded for this operation.' : 'Unconfirmed')}</KeyValue>
        <KeyValue label={t('Could not check')}>{demoApi && data.unknowns.length > 0
          ? <ul className="m-0 grid list-none gap-1.5 p-0">{data.unknowns.map(input => <li key={input}>
            <strong>{t(priorityWords[input] ?? input)}</strong>{' '}{demoEvidence(demoApi, input, t)}
          </li>)}</ul>
          : data.unknowns.length ? data.unknowns.map(k => t(priorityWords[k] ?? k)).join(', ') : '—'}</KeyValue>
      </KeyValueList>
    </Section>
  </div>;
}
