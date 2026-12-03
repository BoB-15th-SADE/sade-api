import { previewMessages } from '../../logs/preview-samples';
import { publicDemo } from '@/lib/public-demo';
import { FileKey } from 'lucide-react';
import { UploadZone } from '../../components/upload-zone';
// Syslog and Kafka: Connect → Receive samples → Map fields → Done (stored rows, then the analysis).
// Until the mapping is applied, vector only passes a few parsed messages to backend; nothing is stored.
import { useQuery } from '@tanstack/react-query';
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { Link, useParams } from 'react-router';
import { Icon } from '../../components/Icon';
import { KeyValue, KeyValueList, Section } from '../../components/section';
import { ErrorState, Loading } from '../../components/states';
import { formatAgo } from '../../components/values';
import { useT } from '../../i18n/i18n';
import { PageHead } from '../../layout/Shell';
import { applyAnalysis, logsApi, pace, sleep, type KafkaCheck, type LogStatus, type Preview, type StreamState } from '../../logs/api';
import {
  STREAM_BODY_KEYS,
  STREAM_ENVELOPE,
  STREAM_INFO,
  STREAM_TIME,
  KAFKA_PROTOCOLS,
  SASL_MECHANISMS,
  kafkaFormKey,
  usesSasl,
  usesTls,
  kstTime,
  liveGroup,
  periodInput,
  missingFields,
  parsed,
  splitList,
  streamKeys,
  streamMappingOf,
  streamResolve,
  suggestStream,
  emptyLabel,
  type KafkaForm,
  type KafkaProtocol,
  type KafkaSecret,
  type LogField,
  type StreamChoice,
  type StreamSource,
} from '../../logs/model';
import { Actions, ApplyResult, CheckModal, FillNote, Help, MapTables, Modal, Note, Progress, Stepper, Tiles, healthReason, inputClass, selectClass, type MissingField } from './parts';
import { SourceZone, StreamCountsView, SyslogPlain, TopicServiceNames, TopicZones, syslogBody, syslogFormFrom, type SyslogForm } from './streamParts';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';
import { DASH } from '../../lib/dash';

const STEPS = ['Connect', 'Receive samples', 'Map fields', 'Done'];
const HEADS = ['Status', 'Connect', 'Receive samples', 'Map fields', 'Done'];
const EMPTY_FORM: KafkaForm = {
  bootstrap_servers: '', topics: '', group_id: 'sade', auto_offset_reset: 'earliest', period_from: '', period_until: '',
  security_protocol: 'PLAINTEXT', sasl_mechanism: 'SCRAM-SHA-512', sasl_username: '', ssl_verify_hostname: true, secrets: {}, clear_secrets: [],
  timezone: '', topic_timezones: {},
};
type Applied = Awaited<ReturnType<typeof applyAnalysis>>;

const asSource = (s: string | undefined): StreamSource | null => (s === 'syslog' || s === 'kafka' ? s : null);

export function StreamPage({ source: fixed }: { source?: StreamSource }) {
  const params = useParams();
  const source = fixed ?? asSource(params.page) ?? 'kafka';
  // A new source starts over.
  return <StreamFlow key={source} source={source} />;
}

function formFrom(conf: Record<string, unknown> | undefined): KafkaForm {
  if (!conf) return EMPTY_FORM;
  const list = (v: unknown) => (Array.isArray(v) ? v.join(', ') : '');
  return {
    bootstrap_servers: list(conf.bootstrap_servers),
    topics: list(conf.topics),
    group_id: typeof conf.group_id === 'string' ? conf.group_id : 'sade',
    // The screen no longer offers "New messages only": a group without a committed offset reads from the earliest.
    auto_offset_reset: 'earliest',
    period_from: typeof conf.period_from === 'string' ? conf.period_from : '',
    period_until: typeof conf.period_until === 'string' ? conf.period_until : '',
    security_protocol: KAFKA_PROTOCOLS.some(([p]) => p === conf.security_protocol) ? (conf.security_protocol as KafkaProtocol) : 'PLAINTEXT',
    sasl_mechanism: typeof conf.sasl_mechanism === 'string' ? conf.sasl_mechanism : 'SCRAM-SHA-512',
    sasl_username: typeof conf.sasl_username === 'string' ? conf.sasl_username : '',
    ssl_verify_hostname: conf.ssl_verify_hostname !== false,
    secrets: {},
    clear_secrets: [],
    timezone: typeof conf.timezone === 'string' ? conf.timezone : '',
    topic_timezones: conf.topic_timezones && typeof conf.topic_timezones === 'object' ? (conf.topic_timezones as Record<string, string>) : {},
  };
}

// "Asia/Seoul", or "UTC (ny-logs: America/New_York)" with zones per topic; the default when none is set.
function zoneText(conf: Record<string, unknown>, fallback: string, t: (s: string, v?: Record<string, string | number>) => string): string {
  const zone = typeof conf.timezone === 'string' && conf.timezone ? conf.timezone : t('SADE default ({zone})', { zone: fallback });
  const topics = conf.topic_timezones && typeof conf.topic_timezones === 'object' ? Object.entries(conf.topic_timezones as Record<string, string>) : [];
  return topics.length ? `${zone} (${topics.map(([k, v]) => `${k}: ${v}`).join(', ')})` : zone;
}

// Which secrets the saved connection has (the values never come back from backend).
const savedSecrets = (conf: Record<string, unknown> | undefined): Partial<Record<KafkaSecret, boolean>> =>
  conf?.secrets && typeof conf.secrets === 'object' ? (conf.secrets as Partial<Record<KafkaSecret, boolean>>) : {};
const protocolLabel = (p: unknown) => KAFKA_PROTOCOLS.find(([x]) => x === p)?.[1] ?? 'Plaintext (no TLS, no SASL)';

function StreamFlow({ source }: { source: StreamSource }) {
  const t = useT();
  const info = STREAM_INFO[source];
  const fieldsQ = useQuery({ queryKey: ['logs', 'fields'], queryFn: logsApi.fields, staleTime: Infinity });
  const stateQ = useQuery({ queryKey: ['logs', 'stream', source], queryFn: () => logsApi.stream(source), staleTime: 0 });
  const [stream, setStream] = useState<StreamState | null>(null);
  const [status, setStatus] = useState<LogStatus | null>(null);
  const [step, setStep] = useState(1);
  const [form, setForm] = useState<KafkaForm>(EMPTY_FORM);
  const [syslogForm, setSyslogForm] = useState<SyslogForm>(syslogFormFrom(undefined));
  // Kafka: a service name per topic (saved in the service.name rule)
  const [topicNames, setTopicNames] = useState<Record<string, string>>({});
  const [check, setCheck] = useState<{ result: KafkaCheck; key: string } | null>(null);
  const [choice, setChoice] = useState<StreamChoice>({});
  const [cleared, setCleared] = useState<Set<string>>(new Set());
  const [highlight, setHighlight] = useState<string[]>([]);
  const [stored, setStored] = useState<(Preview & { waiting: boolean }) | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [waitFrom, setWaitFrom] = useState(Date.now());
  const [modal, setModal] = useState<null | 'check' | 'disconnect'>(null);
  const [applied, setApplied] = useState<{ result: Applied; rows: number } | null>(null);
  const started = useRef(false);
  // False once the page is gone: an answer that arrives later (a poll in flight, the stored-row watch) must not set
  // state on it. In tests that happened after the test environment was torn down ("window is not defined").
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  // First load: open on the status view for a live source, on samples for one waiting for its mapping.
  useEffect(() => {
    if (!stateQ.data || started.current) return;
    started.current = true;
    const v = stateQ.data;
    setStream(v);
    setForm(formFrom(v.connection?.config));
    setSyslogForm(syslogFormFrom(v.connection?.config));
    setTopicNames(v.mapping?.['service.name']?.topics ?? {});
    setStep(!v.connection ? 1 : v.connection.state === 'preview' ? 2 : 0);
    void logsApi.status().then(v => mounted.current && setStatus(v), () => undefined);
  }, [stateQ.data]);

  // Receive samples: ask for the newest messages every 2 seconds.
  useEffect(() => {
    if (step !== 2 || publicDemo) return;
    const timer = setInterval(() => {
      logsApi.stream(source).then(
        v => mounted.current && setStream(s => (s ? { ...s, samples: v.samples, last_sample_at: v.last_sample_at } : v)),
        e => mounted.current && setError(e instanceof Error ? e.message : String(e)),
      );
    }, Math.max(2000 * pace.scale, 100));
    return () => clearInterval(timer);
  }, [step, source]);

  // Status view: what vector did with the messages, read again every 10 seconds (the first load may come from the
  // cache of an earlier visit).
  useEffect(() => {
    if (step !== 0) return;
    const load = () =>
      logsApi.stream(source).then(
        v => mounted.current && setStream(s => (s ? { ...s, counts: v.counts, dropped: v.dropped } : v)),
        () => undefined,
      );
    void load();
    const timer = setInterval(() => void load(), Math.max(10000 * pace.scale, 100));
    return () => clearInterval(timer);
  }, [step, source]);

  const back = (
    <Button variant="ghost" size="icon-sm" asChild aria-label={t('Back to Log Sources')}>
      <Link to="/logs"><Icon name="back" /></Link>
    </Button>
  );
  const live = stream?.connection?.state === 'live';
  const actions = stream?.connection ? (
    <>
      <span className={cn('rounded-sm px-2 py-0.5 text-[13.5px] font-medium', live ? 'bg-ok-bg text-ok' : 'bg-amber-bg text-amber')}>{t(live ? 'Collecting' : 'Not storing yet')}</span>
      <Button variant="outline" onClick={() => setModal('disconnect')}>{t('Disconnect')}</Button>
    </>
  ) : null;
  const head = <PageHead title={t(info.label)} sub={t(info.sub)} back={back} actions={actions} />;
  if (fieldsQ.isError || stateQ.isError)
    return (
      <>
        {head}
        <ErrorState error={fieldsQ.error ?? stateQ.error} what={info.label} flush onRetry={() => void (fieldsQ.refetch(), stateQ.refetch())} />
      </>
    );
  if (!fieldsQ.data || !stream)
    return (
      <>
        {head}
        <Section><Loading /></Section>
      </>
    );
  const fields: LogField[] = fieldsQ.data;
  const samples = stream.samples;
  const value = (name: string) => {
    const r = streamResolve(source, choice, samples, name);
    // vector keeps the message time when no key gives a time
    if (name === '@timestamp' && r.hit < r.total) r.note = STREAM_TIME[source][r.hit ? 'some' : 'all'];
    return r;
  };
  // A service name given per topic fills service.name even when no key is mapped.
  const named = source === 'kafka' && Object.values(topicNames).some(v => v.trim());
  const missing = (): MissingField[] => missingFields(fields, value, ['@timestamp']).filter(f => !(named && f.name === 'service.name'));
  const zoneDefault = stream.default_timezone ?? 'Asia/Seoul';
  const fail = (e: unknown) => setError(e instanceof Error ? e.message : String(e));

  function goStep(n: number) {
    setError('');
    if (n === 2) setWaitFrom(Date.now());
    if (n === 3 && !Object.keys(choice).length) {
      setChoice(suggestStream(fields, samples, stream!.default_mapping, stream!.mapping, true));
      setCleared(new Set());
    }
    setStep(n);
  }

  async function act(fn: () => Promise<void>) {
    if (busy) return;
    setBusy(true);
    setError('');
    try {
      await fn();
    } catch (e) {
      if (mounted.current) fail(e);
    } finally {
      if (mounted.current) setBusy(false);
    }
  }

  const testKafka = (next = form) =>
    act(async () => {
      const key = kafkaFormKey(next);
      setCheck({ result: await logsApi.testKafka(next), key });
    });

  // A check started while another was running is skipped (act), so the last check can be for older settings. Connecting
  // then checks these settings first and goes on only if they pass.
  const connect = () =>
    act(async () => {
      if (source === 'kafka' && check?.key !== kafkaFormKey(form)) {
        const result = await logsApi.testKafka(form);
        setCheck({ result, key: kafkaFormKey(form) });
        if (!result.ok) return;
      }
      if (publicDemo) {
        const samples = previewMessages(source, splitList(form.topics));
        setStream(s => s && ({ ...s, samples }));
        setChoice({});
        setForm(f => ({ ...f, secrets: {}, clear_secrets: [] }));
        goStep(2);
        return;
      }
      const v = await logsApi.connect(source, source === 'kafka' ? form : undefined, source === 'syslog' ? syslogBody(syslogForm) : undefined);
      setStream(s => ({ ...s!, connection: v.connection, samples: [], last_sample_at: null }));
      // Saved now; the screen keeps none of the secret values.
      setForm(f => ({ ...f, secrets: {}, clear_secrets: [] }));
      setChoice({});
      goStep(2);
    });

  // Like the CSV preview: wait until stored rows stop growing, then open the stored-row check.
  async function watch(since: string) {
    let last = -1;
    let same = 0;
    let p: Preview = { rows: 0, sample: [] };
    for (let k = 0; k < 30 && same < 3; k++) {
      await sleep(2000);
      p = await logsApi.preview(since, source);
      if (!mounted.current) return;
      same = p.rows && p.rows === last ? same + 1 : 0;
      last = p.rows;
      setStored({ ...p, waiting: true });
    }
    setStored({ ...p, waiting: false });
  }

  const applyMapping = () =>
    act(async () => {
      const v = await logsApi.saveStreamMapping(source, streamMappingOf(choice, source === 'kafka' ? topicNames : {}));
      setStream(s => ({ ...s!, mapping: v.mapping, mapping_updated_at: v.updated_at, connection: s!.connection ? { ...s!.connection, state: 'live' } : s!.connection }));
      setStored({ rows: 0, sample: [], waiting: true });
      setHighlight([]);
      setStep(4);
      await watch(v.since);
    });

  const analyze = () =>
    act(async () => {
      setApplied(null);
      const result = await applyAnalysis();
      const st = await logsApi.status();
      setApplied({ result, rows: st.clickhouse?.rows ?? 0 });
    });

  const disconnect = () =>
    act(async () => {
      setModal(null);
      await logsApi.disconnect(source);
      setStream(s => ({ ...s!, connection: null, samples: [], last_sample_at: null }));
      setChoice({});
      setStep(1);
    });

  // Only the four fields an API needs stop a save; they are marked in place. Other empty fields show as empty rows.
  function save() {
    const needed = missing().filter(f => fields.find(x => x.name === f.name)?.group === 'required');
    if (needed.length) {
      setHighlight(needed.map(f => f.name));
      setError(t('Pick a key for the highlighted fields.'));
      return;
    }
    void applyMapping();
  }

  let body: ReactNode = null;
  const err = error ? <Note tone="danger">{error}</Note> : null;
  const cancel = live ? <Button variant="ghost" onClick={() => goStep(0)}>{t('Cancel')}</Button> : null;

  if (step === 0) {
    const conf = stream.connection?.config ?? {};
    const got = status?.clickhouse?.sources?.[source];
    const mapped = fields.filter(f => stream.mapping?.[f.name]?.keys.length || stream.mapping?.[f.name]?.topics);
    const plain = syslogFormFrom(conf);
    const kv: [string, string][] =
      source === 'kafka'
        ? [
            ['Brokers', formFrom(conf).bootstrap_servers],
            ['Topics', formFrom(conf).topics],
            ['Consumer group', liveGroup(formFrom(conf))],
            ['Security', t(protocolLabel(conf.security_protocol)) + (conf.sasl_username ? ` (${String(conf.sasl_mechanism)}, ${String(conf.sasl_username)})` : '')],
            ['Period (Korean time)', conf.period_from || conf.period_until ? `${String(conf.period_from || '…')} ~ ${String(conf.period_until || '…')}` : t('No period')],
            ['Log time zone', zoneText(conf, zoneDefault, t)],
          ]
        : [
            ['Address', `${stream.listen?.host ?? location.hostname}:${stream.listen?.port ?? 6514}`],
            ['Protocol', t('TCP with TLS (RFC 5425)')],
            ['Plaintext syslog', plain.tcp || plain.udp
              ? `${[plain.tcp && 'TCP', plain.udp && 'UDP'].filter(Boolean).join(', ')} ${stream.listen?.plain_bind ?? '127.0.0.1'}:${stream.listen?.plain_port ?? 1514} (${plain.allow})`
              : t('Off')],
            ['Log time zone', zoneText(conf, zoneDefault, t)],
          ];
    body = (
      <div className="flex flex-col gap-3 px-5 py-4">
        <Tiles
          items={[
            ['Stored rows', (got?.rows ?? 0).toLocaleString('en-US')],
            ['Last stored', got?.last_ingested_at ? formatAgo(got.last_ingested_at, t) : DASH],
            ['Collecting since', kstTime(stream.connection?.updated_at)],
          ]}
        />
        {healthReason(status?.streams?.[source]?.health, t) && <Note>{healthReason(status?.streams?.[source]?.health, t)}</Note>}
        <Help>{t('Messages go through the saved mapping, normalize and masking into ClickHouse. Stored rows count every row from this source.')}</Help>
        <StreamCountsView counts={stream.counts} dropped={stream.dropped ?? []} />
        <h3 className="text-[15px] font-semibold">{t('Connection')}</h3>
        <KeyValueList>
          {kv.map(([k, v]) => (
            <KeyValue key={k} label={t(k)} className="font-mono text-[14px]">{v}</KeyValue>
          ))}
        </KeyValueList>
        <h3 className="text-[15px] font-semibold">
          {t('Saved mapping')} <span className="text-[14px] font-normal text-muted-foreground">{kstTime(stream.mapping_updated_at)} KST</span>
        </h3>
        {mapped.length ? (
          <table className="w-full text-[14.5px]">
            <thead>
              <tr className="border-b border-line text-left text-[13.5px] text-muted-foreground">
                <th className="px-3 py-2 font-normal">{t('SADE field')}</th>
                <th className="px-3 py-2 font-normal">{t('Message key')}</th>
              </tr>
            </thead>
            <tbody>
              {mapped.map(f => (
                <tr key={f.name}>
                  <td className="px-3 py-2 font-mono">{f.name}</td>
                  <td className="px-3 py-2 font-mono">
                    {[
                      stream.mapping![f.name]!.keys.join(', '),
                      ...Object.entries(stream.mapping![f.name]!.topics ?? {}).map(([topic, name]) => `${topic} → ${name}`),
                    ].filter(Boolean).join(', ')}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <Help>{t('No saved mapping')}</Help>
        )}
        {err}
        <Actions>
          <Button variant="ghost" onClick={() => goStep(1)}>{t('Change connection')}</Button>
          <Button variant="outline" onClick={() => goStep(2)}>{t('Change mapping')}</Button>
          <Button asChild><Link to="/logs">{t('Done')}</Link></Button>
        </Actions>
      </div>
    );
  } else if (step === 1 && source === 'kafka') {
    const changed = !!check && check.key !== kafkaFormKey(form);
    const ready = !!check?.result.ok && !changed;
    const c = check?.result;
    const answered = !!c?.kafka?.ok;
    const period = !!(form.period_from || form.period_until);
    const chosen = new Set(splitList(form.topics));
    const byName = new Map((c?.topics ?? []).map(x => [x.name, x]));
    const cut = answered && c!.warnings.some(w => /only the first/.test(w));
    const setField = (k: keyof KafkaForm, v: string, recheck = false) => {
      const next = { ...form, [k]: v } as KafkaForm;
      setForm(next);
      if (recheck && answered) void testKafka(next);
    };
    const toggleTopic = (name: string, on: boolean) => {
      const set = new Set(splitList(form.topics));
      if (on) set.add(name);
      else set.delete(name);
      setField('topics', [...set].join(', '), true);
    };
    const hint = ready
      ? ''
      : !c
        ? 'Enter the bootstrap servers and consumer group, then check the connection. The topics appear after the check.'
        : changed
          ? chosen.size
            ? 'Settings changed. The connection is checked again when you connect.'
            : 'Choose at least one topic.'
          : c.problems.length
            ? 'Fix the problems above, then check again.'
            : 'Choose at least one topic.';
    body = (
      <div className="flex flex-col gap-3 px-5 py-4">
        <Field id="kf-bootstrap" label="Bootstrap servers" help="host:port, separated by commas. Vector reads from the SADE server, so these and the broker addresses Kafka hands back (advertised.listeners) must be reachable from it.">
          <input id="kf-bootstrap" className={inputClass} value={form.bootstrap_servers} placeholder="broker1:9092, broker2:9092" autoComplete="off" onChange={e => setField('bootstrap_servers', e.target.value)} />
        </Field>
        <Field id="kf-group" label="Consumer group" help={'Vector commits offsets under this group after you apply the mapping. Samples are read with a separate "<group>-preview-…" group, so this group still starts from its own offset. Ask for read rights on every group starting with this name (prefixed ACL): SADE also uses "<group>-preview-…" and "<group>-period-…".'}>
          <input id="kf-group" className={inputClass} value={form.group_id} placeholder="sade" autoComplete="off" onChange={e => setField('group_id', e.target.value)} />
        </Field>
        <KafkaSecurity form={form} saved={savedSecrets(stream.connection?.config)} onChange={p => setForm(f => ({ ...f, ...p }))} />
        <div>
          <Button variant={answered ? 'outline' : 'default'} disabled={busy} onClick={() => void testKafka()}>{t(c ? 'Check again' : 'Check connection')}</Button>
        </div>
        {c && (
          <ul className="flex flex-col gap-1 text-[14.5px]">
            {c.brokers.map(b => (
              <li key={b.server}>
                <span className={cn('rounded-sm px-1.5 text-[13px]', b.ok ? 'bg-ok-bg text-ok' : 'bg-danger-bg text-danger')}>{t(b.ok ? 'Reachable' : 'Not reachable')}</span>{' '}
                <span className="font-mono">{b.server}</span> {!b.ok && <span className="text-muted-foreground">{b.error}</span>}
              </li>
            ))}
            {c.kafka && !publicDemo && (
              <li>
                <span className={cn('rounded-sm px-1.5 text-[13px]', c.kafka.ok ? 'bg-ok-bg text-ok' : 'bg-danger-bg text-danger')}>{t(c.kafka.ok ? 'Kafka answered' : 'No Kafka answer')}</span>
                {c.kafka.ok && <span className="ml-1 text-muted-foreground">{t(c.kafka.brokers === 1 ? '1 broker' : '{n} brokers', { n: c.kafka.brokers })}</span>}
              </li>
            )}
            {c.kafka?.advertised?.filter(a => !a.ok).map(a => (
              <li key={`adv-${a.server}`}>
                <span className="rounded-sm bg-danger-bg px-1.5 text-[13px] text-danger">{t('Not reachable')}</span>{' '}
                <span className="font-mono">{a.server}</span> <span className="text-muted-foreground">{t('broker address Kafka handed back (advertised.listeners)')}</span>
              </li>
            ))}
          </ul>
        )}
        {c?.problems.map(p => <Note key={p} tone="danger">{t(p)}</Note>)}
        {c?.warnings.map(w => <Note key={w}>{t(w)}</Note>)}
        {answered && (
          <>
            {c!.available_topics.length ? (
              <>
                <h3 className="text-[15px] font-semibold">
                  {t('Topics')} <span className="text-[14px] font-normal text-muted-foreground">{t('Choose the topics to read. Internal topics are hidden')}</span>
                </h3>
                <div className="overflow-x-auto rounded-md border border-line">
                  <table className="w-full text-[14.5px]">
                    <thead>
                      <tr className="border-b border-line text-left text-[13.5px] text-muted-foreground">
                        <th className="w-8 px-3 py-2" />
                        <th className="px-3 py-2 font-normal">{t('Topic')}</th>
                        <th className="px-3 py-2 text-right font-normal">{t('Partitions')}</th>
                        <th className="px-3 py-2 text-right font-normal">{t('Messages kept')}</th>
                        {period && <th className="px-3 py-2 text-right font-normal">{t('Sent since the period start')}</th>}
                        <th className="px-3 py-2 font-normal">{t('Oldest kept (KST)')}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {c!.available_topics.map(a => {
                        const row = byName.get(a.name);
                        return (
                          <tr key={a.name}>
                            <td className="px-3 py-2"><input type="checkbox" aria-label={a.name} checked={chosen.has(a.name)} onChange={e => toggleTopic(a.name, e.target.checked)} /></td>
                            <td className="px-3 py-2 font-mono">{a.name}</td>
                            <td className="px-3 py-2 text-right tabular-nums">{a.partitions}</td>
                            <td className="px-3 py-2 text-right tabular-nums">{row?.messages != null ? row.messages.toLocaleString('en-US') : DASH}</td>
                            {period && <td className="px-3 py-2 text-right tabular-nums">{row?.from_start != null ? row.from_start.toLocaleString('en-US') : DASH}</td>}
                            <td className="px-3 py-2">{row?.oldest ? <span className="font-mono">{kstTime(row.oldest)}</span> : row?.chosen ? <span className="text-faint">{DASH}</span> : <span className="text-muted-foreground">{t('Check to show')}</span>}</td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
                <Help>{t('Counts and times use the Kafka message time. The period filter uses the time in each log, so the numbers are a guide. Oldest kept is read only for checked topics.')}</Help>
              </>
            ) : (
              <Help>{t('No topics in this Kafka')}</Help>
            )}
            {cut && (
              <Field id="kf-topics" label="Topics not in the list" help="Type names separated by commas.">
                <input id="kf-topics" className={inputClass} value={form.topics} placeholder="app-logs" onChange={e => setField('topics', e.target.value)} />
              </Field>
            )}
            <Field id="kf-period" label="Period (Korean time)" help="Optional, to the minute. Only messages whose log time falls in the period are stored; the end minute is included. Leave a side empty to keep it open. Log times without a time zone are read as Korean time.">
              <div className="flex items-center gap-2">
                <input type="datetime-local" step={60} id="kf-period" aria-label={t('Period start')} className={inputClass} value={periodInput(form.period_from, 'from')} onChange={e => setField('period_from', e.target.value, true)} />
                <span>{DASH}</span>
                <input type="datetime-local" step={60} aria-label={t('Period end')} className={inputClass} value={periodInput(form.period_until, 'until')} onChange={e => setField('period_until', e.target.value, true)} />
              </div>
            </Field>
            {period && <Help>{t("The period limits what is stored, not what is read: SADE still reads the topic's kept messages and drops those outside the period.")}</Help>}
            <SourceZone value={form.timezone} fallback={zoneDefault} onChange={v => setForm(f => ({ ...f, timezone: v }))} />
            <TopicZones topics={[...chosen]} value={form.topic_timezones} fallback={form.timezone || zoneDefault} onChange={v => setForm(f => ({ ...f, topic_timezones: v }))} />
          </>
        )}
        {live && <Note>{t('Collecting now. If you change these settings, storing pauses until you apply the mapping again.')}</Note>}
        {err}
        <Actions>
          {cancel}
          {answered && <Button disabled={busy || !(ready || (changed && chosen.size > 0))} onClick={() => void connect()}>{t(publicDemo ? 'Preview sample messages' : 'Connect and receive samples')}</Button>}
        </Actions>
        {hint && <p className="text-right text-[14px] text-muted-foreground">{t(hint)}</p>}
      </div>
    );
  } else if (step === 1) {
    const host = publicDemo ? 'logs.meridian.example' : stream.listen?.host ?? location.hostname;
    const port = stream.listen?.port ?? 6514;
    const conf = `# /etc/rsyslog.d/60-sade.conf  (package rsyslog-gnutls)
global(DefaultNetstreamDriverCAFile="/etc/rsyslog.d/sade-syslog.crt")
action(type="omfwd" target="${host}" port="${port}" protocol="tcp"
       StreamDriver="gtls" StreamDriverMode="1"
       StreamDriverAuthMode="x509/name" StreamDriverPermittedPeers="${host}")`;
    body = (
      <div className="flex flex-col gap-3 px-5 py-4">
        <KeyValueList>
          <KeyValue label={t('Address')} className="font-mono">{`${host}:${port}`}</KeyValue>
          <KeyValue label={t('Protocol')}>{t('TCP with TLS (RFC 5425)')}</KeyValue>
          <KeyValue label={t('Formats')}>{t('RFC 5424 or RFC 3164. The message can be JSON or an nginx or Apache access log (combined or common, also with fields added after them).')}</KeyValue>
        </KeyValueList>
        {!publicDemo && <><Help>{t('Install the certificate on each sender and point it at this address. The certificate is self-signed unless you replace it in the syslog-certs volume.')}</Help>
        <div>
          <Button variant="outline" asChild>
            <a href="/api/logs/stream/syslog/certificate" download>{t('Download certificate')}</a>
          </Button>
        </div></>}
        <h3 className="text-[15px] font-semibold">{t('rsyslog example')}</h3>
        <pre className="overflow-x-auto rounded-md bg-sunk p-3 font-mono text-[13.5px]">{conf}</pre>
        <SourceZone value={syslogForm.timezone} fallback={zoneDefault} onChange={v => setSyslogForm(f => ({ ...f, timezone: v }))} />
        <SyslogPlain form={syslogForm} onChange={p => setSyslogForm(f => ({ ...f, ...p }))} bind={stream.listen?.plain_bind ?? '127.0.0.1'} port={stream.listen?.plain_port ?? 1514} />
        {live && <Note>{t('Collecting now. If you change these settings, storing pauses until you apply the mapping again.')}</Note>}
        {err}
        <Actions>
          {cancel}
          <Button disabled={busy} onClick={() => void connect()}>{t(publicDemo ? 'Preview sample messages' : 'Start receiving samples')}</Button>
        </Actions>
      </div>
    );
  } else if (step === 2) {
    const n = samples.length;
    const okCount = parsed(samples).length;
    const waited = (Date.now() - waitFrom) / 1000;
    const tip =
      source === 'kafka'
        ? 'No messages yet. Check that the topic has messages and that the brokers are reachable (Change connection → Check connection). With "New messages only", only messages produced from now on arrive.'
        : 'No messages yet. Check that the sender has the certificate, that port 6514 is open to it, and the rsyslog log on the sender.';
    body = (
      <div className="flex flex-col gap-3 px-5 py-4">
        {!publicDemo && <Progress phases={['Connected', 'Waiting for messages', 'Messages received']} current={n ? 2 : 1} />}
        <Help>{t('Nothing is stored until the mapping is applied. Known sensitive values are masked in samples, but other formats can still show.')}</Help>
        {!n && waited > 20 && <Note>{t(tip)}</Note>}
        {n > 0 && (
          <p className={cn('text-[14px]', n > okCount ? 'text-amber' : 'text-muted-foreground')}>
            {t(publicDemo ? 'Sample messages: {n}. Parsed: {m}.' : 'Received {n}, parsed {m}, not parsed {k}', { n, m: okCount, k: n - okCount })}
          </p>
        )}
        {n > 0 && !okCount && <Note tone="danger">{t('Messages arrive, but none is JSON or an nginx or Apache access log, so their fields cannot be mapped.')}</Note>}
        {okCount > 0 && n > okCount && <Note>{t('Messages that are not JSON or an nginx or Apache access log are left out of the mapping. Ask for samples of every log format the topic carries.')}</Note>}
        {n > 0 && (
          <div className="overflow-x-auto rounded-md border border-line">
            <table className="w-full table-fixed text-[14.5px]">
              <thead>
                <tr className="border-b border-line text-left text-[13.5px] text-muted-foreground">
                  <th className="w-[12%] px-3 py-2 font-normal">{t('Received')}</th>
                  <th className="w-[12%] px-3 py-2 font-normal">{t('Format')}</th>
                  <th className="w-[30%] px-3 py-2 font-normal">{t(source === 'kafka' ? 'Topic, partition, offset' : 'Host, app')}</th>
                  <th className="px-3 py-2 font-normal">{t('Message')}</th>
                </tr>
              </thead>
              <tbody>
                {samples.slice(0, 10).map((s, i) => {
                  const env = STREAM_ENVELOPE[source].filter(k => s.envelope?.[k] != null).map(k => `${k}=${s.envelope![k]}`).join(', ');
                  const preview = s.fields
                    ? Object.entries(s.fields)
                        .slice(0, 4)
                        .map(([k, v]) => `${k}=${typeof v === 'object' ? JSON.stringify(v) : String(v)}`)
                        .join('  ')
                    : (s.text ?? '');
                  return (
                    <tr key={i}>
                      <td className="px-3 py-2">{formatAgo(new Date(s.received_at * 1000).toISOString(), t)}</td>
                      <td className="px-3 py-2">
                        <span className={cn('rounded-sm px-1.5 text-[13px]', s.fields ? 'bg-ok-bg text-ok' : 'bg-amber-bg text-amber')}>{s.fields ? s.format : t('Not parsed')}</span>
                      </td>
                      <td className="truncate px-3 py-2 font-mono text-[13.5px]">{env}</td>
                      <td className="truncate px-3 py-2 font-mono text-[13.5px]" title={preview}>{preview}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        {err}
        <Actions>
          <Button variant="ghost" onClick={() => goStep(1)}>{t('Change connection')}</Button>
          <Button disabled={!okCount} onClick={() => goStep(3)}>{t(okCount === 1 ? 'Map fields (1 message)' : 'Map fields ({n} messages)', { n: okCount })}</Button>
        </Actions>
      </div>
    );
  } else if (step === 3) {
    const okCount = parsed(samples).length;
    const keys = streamKeys(samples);
    body = !okCount ? (
      <div className="flex flex-col items-center gap-3 px-5 py-10 text-center">
        <strong>{t('No received messages to map yet')}</strong>
        <Help>{t(live ? 'The saved mapping stays in use. Go back and wait for a few messages to change it.' : 'Go back and wait for a few messages, then map their keys.')}</Help>
        <Button onClick={() => goStep(2)}>{t('Receive samples')}</Button>
      </div>
    ) : (
      <div className="flex flex-col gap-3 px-5 py-4">
        <p className={cn('text-[14px]', samples.length > okCount ? 'text-amber' : 'text-muted-foreground')}>
          {t(publicDemo ? 'Sample messages: {n}. Parsed: {m}.' : 'Received {n}, parsed {m}, not parsed {k}', { n: samples.length, m: okCount, k: samples.length - okCount })}
        </p>
        <Help>{t(okCount === 1 ? 'Keys found in 1 received message. Suggestions come from common key names; check each value.' : 'Keys found in {n} received messages. Suggestions come from common key names; check each value.', { n: okCount })}</Help>
        <FillNote fill={highlight} />
        <MapTables
          fields={fields}
          sourceLabel="Message key"
          fill={highlight}
          value={f => value(f.name)}
          source={(f, miss) => {
            const body = STREAM_BODY_KEYS[f.name];
            if (body)
              return (
                <td className="px-3 py-2 align-middle text-[14px]">
                  <span className="text-muted-foreground">{t('Read automatically from')}</span> <span className="font-mono">{body.join(', ')}</span>
                </td>
              );
            const key = choice[f.name]?.[0] ?? '';
            return (
              <td className="px-3 py-2 align-middle">
                <select
                  className={cn(selectClass, 'w-full')}
                  aria-invalid={miss || undefined}
                  aria-label={t('Message key for {field}', { field: f.name })}
                  value={key}
                  onChange={e => {
                    const v = e.target.value;
                    setChoice(c => ({ ...c, [f.name]: v ? [v] : [] }));
                    setCleared(s => {
                      const n = new Set(s);
                      if (v) n.delete(f.name);
                      else n.add(f.name);
                      return n;
                    });
                    setHighlight(h => h.filter(x => x !== f.name));
                  }}
                >
                  <option value="">{t(emptyLabel(!!key, cleared.has(f.name)))}</option>
                  <optgroup label={t('Keys in the received messages')}>
                    {keys.map(k => (
                      <option key={k} value={k}>{k}</option>
                    ))}
                  </optgroup>
                </select>
              </td>
            );
          }}
        />
        {source === 'kafka' && <TopicServiceNames topics={splitList(form.topics)} value={topicNames} onChange={setTopicNames} />}
        {err}
        <Actions>
          <Button variant="ghost" onClick={() => goStep(2)}>{t('More samples')}</Button>
          <Button disabled={busy} onClick={save}>{t(live ? 'Save mapping' : 'Apply and start storing')}</Button>
        </Actions>
      </div>
    );
  } else {
    const rows = stored?.rows ?? 0;
    const waiting = !stored || stored.waiting;
    body = (
      <div className="flex flex-col gap-3 px-5 py-4">
        {waiting && !rows && <Progress phases={['Saving rows']} current={0} />}
        {rows > 0 && <p className="m-0 text-[16px]" data-stored=""><strong>{t('{n} rows stored', { n: rows.toLocaleString('en-US') })}</strong></p>}
        {stored && !stored.waiting && !rows && <Note tone="danger">{t('No rows reached ClickHouse yet. Check that messages still arrive and that required fields are mapped.')}</Note>}
        {applied ? <ApplyResult result={applied.result} rows={applied.rows} /> : busy && rows > 0 && <Progress phases={['Building inventory and flows']} current={0} />}
        {err}
        <Actions>
          {!applied && <Button variant="ghost" onClick={() => goStep(3)}>{t('Back to mapping')}</Button>}
          {rows > 0 && !applied && <Button variant="outline" onClick={() => setModal('check')}>{t('Check stored rows')}</Button>}
          <Button variant="outline" asChild><Link to="/logs">{t('Back to Log Sources')}</Link></Button>
          {!applied && <Button disabled={!rows || busy} onClick={() => void analyze()}>{t('Start analysis')}</Button>}
        </Actions>
      </div>
    );
  }

  return (
    <>
      {head}
      {step > 0 && <Stepper steps={STEPS} current={Math.min(step, 4)} />}
      <Section
        title={t(HEADS[step]!)}
        aside={stream.last_sample_at && step < 4 ? <span className="text-[14px] text-muted-foreground">{t('Last message {ago}', { ago: formatAgo(new Date(stream.last_sample_at * 1000).toISOString(), t) })}</span> : undefined}
      >
        {body}
      </Section>
      {modal === 'check' && (
        <CheckModal
          fields={fields}
          sample={stored?.sample ?? []}
          sourceLabel="Message key"
          source={name => {
            if (STREAM_BODY_KEYS[name]) return { node: t('Read automatically'), mapped: false };
            const keys = stream.mapping?.[name]?.keys ?? [];
            const topics = Object.entries(stream.mapping?.[name]?.topics ?? {}).map(([topic, v]) => `${topic} → ${v}`);
            const shown = [...keys, ...topics];
            return shown.length ? { node: <span className="font-mono">{shown.join(', ')}</span>, mapped: true } : { node: <span className="text-muted-foreground">{t('Not mapped')}</span>, mapped: false };
          }}
          onClose={() => setModal(null)}
          onFix={() => {
            setModal(null);
            setStep(3);
          }}
        />
      )}
      {modal === 'disconnect' && (
        <Modal
          title={t('Disconnect {source}?', { source: info.label })}
          onClose={() => setModal(null)}
          actions={
            <>
              <Button variant="outline" onClick={() => setModal(null)}>{t('Cancel')}</Button>
              <Button onClick={() => void disconnect()}>{t('Disconnect')}</Button>
            </>
          }
        >
          <p>{t(source === 'kafka' ? 'Vector stops reading the topics. Rows already stored stay in ClickHouse. The saved mapping is kept for the next connection.' : 'Vector stops receiving syslog. Rows already stored stay in ClickHouse. The saved mapping is kept for the next connection.')}</p>
        </Modal>
      )}
    </>
  );
}

function Field({ id, label, help, children }: { id: string; label: string; help?: string; children: ReactNode }) {
  const t = useT();
  return (
    <div className="flex flex-col gap-1">
      <label htmlFor={id} className="text-[14.5px] font-medium">{t(label)}</label>
      {children}
      {help && <p className="text-[13.5px] text-muted-foreground">{t(help)}</p>}
    </div>
  );
}

// A PEM file picked with a button like the others on the page (the browser's own file control looks different on each
// browser). The file is read in the browser; only its text goes to the form.
function PemFile({ id, accept, onText }: { id: string; accept: string; onText: (text: string) => void }) {
  const t = useT();
  const [name, setName] = useState('');
  return (
    <>
      <UploadZone layout="inline" icon={FileKey} selectedName={name} label={t('Choose file')}
        id={id}
        accept={accept}
        onChange={e => {
          const file = e.target.files?.[0];
          if (!file) return;
          setName(file.name);
          void file.text().then(onText);
          e.target.value = '';
        }}
      />
    </>
  );
}

// TLS and SASL for the Kafka connection. Secret values are sent with the check and the
// connection only; backend keeps them in files vector reads, and the saved connection says only which ones are set.
function KafkaSecurity({ form, saved, onChange }: { form: KafkaForm; saved: Partial<Record<KafkaSecret, boolean>>; onChange: (p: Partial<KafkaForm>) => void }) {
  const t = useT();
  const p = form.security_protocol;
  const isSet = (n: KafkaSecret) => !!saved[n] && !form.clear_secrets.includes(n);
  const put = (n: KafkaSecret, v: string) => onChange({ secrets: { ...form.secrets, [n]: v }, clear_secrets: form.clear_secrets.filter(x => x !== n) });
  const remove = (n: KafkaSecret) => onChange({ secrets: { ...form.secrets, [n]: '' }, clear_secrets: [...new Set([...form.clear_secrets, n])] });
  const state = (n: KafkaSecret, none: string) =>
    form.secrets[n] ? t('New value entered') : isSet(n) ? t('Saved') : t(none);
  const removeButton = (n: KafkaSecret) =>
    isSet(n) && !form.secrets[n] ? (
      <Button variant="ghost" size="xs" onClick={() => remove(n)}>{t('Remove')}</Button>
    ) : null;
  const pem = (n: KafkaSecret, id: string, label: string, none: string, help?: string) => (
    <Field id={id} label={label} help={help}>
      <div className="grid min-w-0 gap-1.5">
        <PemFile id={id} accept={n === 'ssl_key_pem' ? '.pem,.key' : '.pem,.crt,.cer'} onText={text => put(n, text)} />
        <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">{state(n, none)}{removeButton(n)}</div>
      </div>
    </Field>
  );
  return (
    <div className="flex flex-col gap-3 rounded-md border border-line px-4 py-3">
      <Field id="kf-security" label="Security protocol" help="Ask the Kafka team which listener SADE should use. Secrets are sent to the SADE server only, kept in a file that only backend and Vector read, and never shown again.">
        <select id="kf-security" className={cn(selectClass, 'max-w-[320px]')} value={p} onChange={e => onChange({ security_protocol: e.target.value as KafkaProtocol })}>
          {KAFKA_PROTOCOLS.map(([value, label]) => (
            <option key={value} value={value}>{t(label)}</option>
          ))}
        </select>
      </Field>
      {usesSasl(p) && (
        <>
          <Field id="kf-mechanism" label="SASL mechanism">
            <select id="kf-mechanism" className={cn(selectClass, 'max-w-[320px]')} value={form.sasl_mechanism} onChange={e => onChange({ sasl_mechanism: e.target.value })}>
              {SASL_MECHANISMS.map(m => (
                <option key={m} value={m}>{m}</option>
              ))}
            </select>
          </Field>
          <Field id="kf-user" label="SASL user name">
            <input id="kf-user" className={inputClass} value={form.sasl_username} autoComplete="off" onChange={e => onChange({ sasl_username: e.target.value })} />
          </Field>
          <Field id="kf-password" label="SASL password" help={isSet('sasl_password') ? 'A password is saved. Type a new one to replace it.' : undefined}>
            <div className="flex items-center gap-2">
              <input
                id="kf-password"
                type="password"
                className={inputClass}
                value={form.secrets.sasl_password ?? ''}
                placeholder={isSet('sasl_password') ? t('Saved') : ''}
                autoComplete="new-password"
                onChange={e => put('sasl_password', e.target.value)}
              />
              {removeButton('sasl_password')}
            </div>
          </Field>
          {p === 'SASL_PLAINTEXT' && <Note>{t('SASL without TLS sends the password unencrypted. Use it only on a network the company trusts.')}</Note>}
        </>
      )}
      {usesTls(p) && (
        <>
          {pem('ssl_ca_pem', 'kf-ca', 'CA certificate (PEM)', 'System CAs are used', 'Needed when the brokers use certificates of the company CA.')}
          {pem('ssl_cert_pem', 'kf-cert', 'Client certificate (PEM)', 'None', 'Only when the brokers ask clients for a certificate (mTLS). Give the key too.')}
          {pem('ssl_key_pem', 'kf-key', 'Client key (PEM)', 'None')}
          {(form.secrets.ssl_key_pem || isSet('ssl_key_pem')) && (
            <Field id="kf-keypass" label="Client key password" help="Only when the key file is encrypted.">
              <div className="flex items-center gap-2">
                <input
                  id="kf-keypass"
                  type="password"
                  className={inputClass}
                  value={form.secrets.ssl_key_password ?? ''}
                  placeholder={isSet('ssl_key_password') ? t('Saved') : ''}
                  autoComplete="new-password"
                  onChange={e => put('ssl_key_password', e.target.value)}
                />
                {removeButton('ssl_key_password')}
              </div>
            </Field>
          )}
          <label className="flex items-center gap-2 text-[14.5px]">
            <input type="checkbox" checked={form.ssl_verify_hostname} onChange={e => onChange({ ssl_verify_hostname: e.target.checked })} />
            {t('Check that the broker certificate matches its address')}
          </label>
          {!form.ssl_verify_hostname && <Note>{t('The broker address is not checked against its certificate. Turn this off only when the Kafka team says the certificates do not carry the addresses.')}</Note>}
        </>
      )}
    </div>
  );
}
