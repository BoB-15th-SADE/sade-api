import { lazy, Suspense, useState } from 'react';
import { Pencil } from 'lucide-react';
import { Link } from 'react-router';
import { RulesAppliedSection } from '../policy/RulesApplied';
import { usePolicyGet, usePolicyWrite, type DataImpact, type SensitiveRules, type SensitiveType } from '../../api/policy';
import { PageHead } from '../../layout/Shell';
import { Icon } from '../../components/Icon';
import { PageTabsList, PageTabsTrigger, TabCount } from '../../components/page-tabs';
import { Section } from '../../components/section';
import { Empty, ErrorState, Loading } from '../../components/states';
import { useLang, useT } from '../../i18n/i18n';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Tabs, TabsContent } from '@/components/ui/tabs';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { Note } from './shared';
import type { EditTarget } from '../policy/DataTypeEditors';
import { canEdit, enabledTypes, putBody, savedBuiltinOverrides, savedImpacts, userRules } from '../policy/rules';
import { Check, Switch, WriteError } from '../policy/ui';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { priorityWords } from '../../components/priority-words';
import { SampleBadge } from '../policy/sample';
import { PadRows, Pager, pageRows, usePaged } from '../policy/Pager';

// Table headers stay English in both languages (Policy screens); one row height so pages keep one height.
const TYPE_HEADS = ['Data Type', 'Category', 'Field Rules', 'Value Rules', 'Impact', 'Status', 'Actions'];
const RULE_HEADS = ['Data Type', 'Match By', 'Rule', 'Status', 'Actions'];
const HEAD_KO: Record<string, string> = { 'Data Type': '유형', Category: '분류', 'Field Rules': '이름 규칙', 'Value Rules': '값 규칙', Impact: '영향도', Status: '사용', Actions: '', 'Match By': '기준', Rule: '규칙' };
// The Impact select needs room for its labels; the mark, switch and icon columns give it up, so the table keeps its
// width and the type names keep theirs.
const TYPE_WIDTHS: Record<string, string> = { 'Field Rules': 'w-24', 'Value Rules': 'w-24', Impact: 'w-40', Status: 'w-16', Actions: 'w-20' };
// How much a type raises an API's priority, named as the API priority screens name it.
// Low: still detected, but it does not raise the priority by itself.
const IMPACTS: DataImpact[] = ['high', 'medium', 'low'];
const ROW = 'h-12';
const ROW_PX = 48;

const RuleEditor = lazy(() => import('../policy/DataTypeEditors').then(m => ({ default: m.RuleEditor })));
const categories = ['all', 'personal', 'financial', 'credential'];

// Rule ids can be reissued on every save, so the key leaves them out.
const detectionKey = (s: SensitiveRules) => JSON.stringify([[...enabledTypes(s)].sort(), userRules(s).map(({ id: _, ...r }) => r), savedBuiltinOverrides(s)]);

const has = (item: SensitiveType, mode: 'field' | 'value') => (item.rules ?? []).some(r => r.mode === mode && r.enabled);

export function DataTypesPage() {
  const t = useT(), rules = usePolicyGet<SensitiveRules>('/rules/sensitive');
  const ko = useLang().lang === 'ko';
  const head = (h: string) => (ko ? HEAD_KO[h] ?? t(h) : t(h));
  const save = usePolicyWrite<SensitiveRules, ReturnType<typeof putBody>>('PUT', '/rules/sensitive');
  const [query, setQuery] = useState(''), [category, setCategory] = useState('all');
  const [editing, setEditing] = useState<EditTarget | null>(null);
  const snapshot = rules.data, editable = canEdit(snapshot);
  // The rules version this visit started from; a higher one means someone saved here since.
  const [firstVersion, setFirstVersion] = useState<number | null>(null);
  if (firstVersion === null && typeof snapshot?.version === 'number') setFirstVersion(snapshot.version);
  const saved = firstVersion !== null && (snapshot?.version ?? 0) > firstVersion;
  // Code flows are built only during a code scan, so a save that changes what is detected (types on or off, user rules)
  // reaches the Flow tab only after a rescan. Impact changes do not touch flows. Dismissing moves the baseline.
  const ruleKey = snapshot ? detectionKey(snapshot) : null;
  const [ruleBase, setRuleBase] = useState<string | null>(null);
  if (ruleBase === null && ruleKey !== null) setRuleBase(ruleKey);
  const rescan = editable && saved && ruleBase !== null && ruleKey !== null && ruleKey !== ruleBase;
  const types = snapshot?.types ?? [];
  const q = query.toLowerCase();
  const rows = types.filter(item => (category === 'all' || item.category === category) &&
    (item.label.toLowerCase().includes(q) || (item.rules ?? []).some(r => r.names.some(n => n.toLowerCase().includes(q)))));
  const custom = snapshot ? userRules(snapshot) : [];
  const typePages = usePaged(rows, [category, query], 'sade.datatypes.pageSize');
  const rulePages = usePaged(custom, null, 'sade.datatypes.pageSize');
  const label = (id: string) => types.find(x => x.id === id)?.label ?? id;
  const pending = editable ? undefined : t('Integration pending');

  const toggleType = (id: string, on: boolean) => snapshot &&
    save.mutate(putBody(snapshot, { enabled_types: on ? [...enabledTypes(snapshot), id] : enabledTypes(snapshot).filter(x => x !== id) }));
  const changeImpact = (item: SensitiveType, level: DataImpact) => {
    if (!snapshot) return;
    const impacts = { ...savedImpacts(snapshot), [item.id]: level };
    if (level === item.default_impact) delete impacts[item.id];
    save.mutate(putBody(snapshot, { impacts }));
  };
  const changeRule = (ruleId: string, change: 'toggle' | 'delete') => snapshot &&
    save.mutate(putBody(snapshot, { custom_rules: custom.flatMap(({ id, ...r }) => id !== ruleId ? [r] : change === 'delete' ? [] : [{ ...r, enabled: !r.enabled }]) }));

  return <>
    <PageHead title={t('Data Types')} actions={<>
      <SampleBadge path="/rules/sensitive" />
      <Button variant="outline" disabled title={t('Coming Soon')}>{t('History')}</Button>
      <Button disabled={!editable} title={pending} onClick={() => setEditing({})}><Icon name="plus" />{t('Add rule')}</Button>
    </>} />
    {editable && snapshot && <RulesAppliedSection rules={snapshot} saved={saved} />}
    {rescan && <div role="status" className="flex items-center gap-2.5 rounded-lg border border-primary-softer bg-primary-soft py-2 pr-2 pl-3.5 text-[14.5px] text-primary-text">
      <Icon name="info" />
      <span>{t('Detection rules changed. The Flow tab shows them after a code rescan.')}</span>
      <Button variant="outline" size="sm" className="ml-auto" asChild><Link to="/code">{t('Scan in Source Code')}</Link></Button>
      <Button variant="ghost" size="sm" aria-label={t('Dismiss rescan notice')} onClick={() => setRuleBase(ruleKey)}>×</Button>
    </div>}
    <Section>
      <Tabs value={category} onValueChange={setCategory} className="gap-0">
        <PageTabsList aria-label={t('Data type categories')} className="overflow-x-auto overflow-y-hidden">
          {categories.map(c => <PageTabsTrigger key={c} value={c}>{t(c === 'all' ? 'All types' : c)}
            <TabCount>{snapshot ? types.filter(item => c === 'all' || item.category === c).length : '—'}</TabCount>
          </PageTabsTrigger>)}
        </PageTabsList>
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-5 py-3">
          <div className="flex min-w-0 flex-1 items-center gap-2"><Icon name="search" className="text-faint" />
            <Input type="search" className="max-w-sm" aria-label={t('Search data types or rules')} placeholder={t('Search data types or rules')} value={query} onChange={e => setQuery(e.target.value)} />
          </div>
          {!editable && snapshot && <span className="text-xs text-muted-foreground">{t('Integration pending')}</span>}
        </div>
        {save.error ? <div className="border-b border-line px-5 py-3"><WriteError error={save.error} /></div> : null}
        <TabsContent value={category} className="mt-0">
          {rules.isLoading ? <Loading /> : rules.error ? <ErrorState error={rules.error} what="data types" onRetry={() => void rules.refetch()} /> :
            <Table className="table-fixed"><TableHeader><TableRow>{TYPE_HEADS.map(h => <TableHead key={h} className={TYPE_WIDTHS[h]}>{head(h)}</TableHead>)}</TableRow></TableHeader>
              <TableBody>{!rows.length ? <TableRow className="hover:bg-transparent"><TableCell colSpan={TYPE_HEADS.length} style={{ height: ROW_PX * typePages.size }} className="align-middle">
                <Empty title="No matching data types" text="Try a different search or filter." /></TableCell></TableRow> : <>{typePages.rows.map(item => <TableRow key={item.id} className={ROW}>
                <TableCell className="font-mono text-[14px] font-medium"><button type="button" disabled={!editable} className="hover:text-primary-text hover:underline disabled:no-underline"
                  onClick={() => setEditing({ ruleId: item.rules?.find(r => r.builtin)?.id })}>{item.label}</button></TableCell>
                <TableCell className="text-[14px]">{t(item.category)}</TableCell>
                {editable ? <>
                  <TableCell><Check on={has(item, 'field')} label={t('Field rules') + ' ' + item.label} /></TableCell>
                  <TableCell><Check on={has(item, 'value')} label={t('Value rules') + ' ' + item.label} /></TableCell>
                </> : ['field', 'value'].map(key => <TableCell key={key} title={pending} className="text-muted-foreground">—</TableCell>)}
                {item.impact ? <TableCell title={pending}><Select value={item.impact} disabled={!editable || save.isPending} onValueChange={v => changeImpact(item, v as DataImpact)}>
                  <SelectTrigger size="sm" className="w-36 text-[14px]" aria-label={t('Data impact {type}', { type: item.label })}>
                    <SelectValue>{t(priorityWords[item.impact]!)}</SelectValue></SelectTrigger>
                  <SelectContent position="popper" align="start">{IMPACTS.map(level => <SelectItem key={level} value={level} className="text-[14px]">{t(priorityWords[level]!)}
                    {level === item.default_impact && <span className="ml-auto rounded bg-sunk px-1.5 py-0.5 text-[12px] text-muted-foreground">{t('default')}</span>}</SelectItem>)}
                  </SelectContent>
                </Select></TableCell> : <TableCell title={pending} className="text-muted-foreground">—</TableCell>}
                {editable ? <TableCell><Switch checked={item.enabled !== false} disabled={save.isPending} label={t('Detect {type}', { type: item.label })} onChange={on => toggleType(item.id, on)} /></TableCell>
                  : <TableCell title={pending} className="text-muted-foreground">—</TableCell>}
                <TableCell><Button variant="ghost" size="icon" disabled={!editable} aria-label={t('Edit rules for {type}', { type: item.label })} title={pending ?? t('Edit built-in rules')}
                  onClick={() => setEditing({ ruleId: item.rules?.find(r => r.builtin)?.id })}><Pencil className="size-4" /></Button></TableCell>
              </TableRow>)}
              <PadRows count={typePages.size - typePages.rows.length} cols={TYPE_HEADS.length} className={ROW} /></>}</TableBody>
            </Table>}
          <Pager page={typePages.page} size={typePages.size} total={typePages.total} setPage={typePages.setPage} setSize={typePages.setSize} label={t('Data type pages')} />
        </TabsContent>
      </Tabs>
      {!editable && <div className="border-t border-line px-5 py-3"><Note>{t('Rule management integration is pending. Saving and testing are not available.')}</Note></div>}
    </Section>

    {editable && <Section title={t('User rules')} aside={<span className="text-xs text-muted-foreground tabular-nums">{custom.length}</span>}>
      {!custom.length ? <Empty title="No user rules yet" /> :
        <Table className="table-fixed"><TableHeader><TableRow>{RULE_HEADS.map(h => <TableHead key={h}>{head(h)}</TableHead>)}</TableRow></TableHeader>
          <TableBody>{rulePages.rows.map(rule => <TableRow key={rule.id} className={ROW}>
            <TableCell className="font-mono text-[14px] font-medium">{label(rule.type_id)}</TableCell>
            <TableCell className="text-[14px]">{t(rule.mode === 'field' ? 'Field name' : 'Value')}
              {rule.mode === 'field' && rule.exact && <span className="ml-1.5 whitespace-nowrap rounded bg-sunk px-1.5 py-0.5 text-[12px] text-muted-foreground">{t('Exact match')}</span>}</TableCell>
            <TableCell className="max-w-[420px] truncate font-mono text-[14px]" title={rule.mode === 'field' ? rule.names.join(', ') : rule.pattern ?? ''}>{rule.mode === 'field' ? rule.names.join(', ') : rule.pattern}</TableCell>
            <TableCell><Switch checked={rule.enabled} disabled={save.isPending} label={t('Use rule for {type}', { type: label(rule.type_id) })} onChange={() => changeRule(rule.id, 'toggle')} /></TableCell>
            <TableCell><div className="flex gap-1">
              <Button variant="ghost" size="sm" onClick={() => setEditing({ ruleId: rule.id })}>{t('Edit')}</Button>
              <Button variant="ghost" size="sm" disabled={save.isPending} onClick={() => changeRule(rule.id, 'delete')}>{t('Delete')}</Button>
            </div></TableCell>
          </TableRow>)}
          <PadRows count={pageRows(rulePages) - rulePages.rows.length} cols={RULE_HEADS.length} className={ROW} /></TableBody>
        </Table>}
      <Pager page={rulePages.page} size={rulePages.size} total={rulePages.total} setPage={rulePages.setPage} setSize={rulePages.setSize} label={t('User rule pages')} />
    </Section>}

    {editing && snapshot && <Suspense fallback={null}><RuleEditor snapshot={snapshot} target={editing} onClose={() => setEditing(null)} /></Suspense>}
  </>;
}
