// The State column (12-06 meeting) and the Sensitive Data icons of the Inventory list.
// State: Shadow, Zombie or a dash, decided by the server from where the API was found and its service's logs
// (models.api_state). Its note on hover always has the same two lines, built from fixed phrases: what is missing
// (spec, then code, then calls), and one thing to do.
// Sensitive Data: one icon per category (personal, financial, credential) the API's labels fall in; hovering an
// icon lists the labels. The category of each label comes from the data type rules (/rules/sensitive).
import type { ReactElement } from 'react';
import { CreditCard, KeyRound, Shapes, UserRound, type LucideIcon } from 'lucide-react';
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip';
import { usePolicyGet } from '../../api/policy';
import type { SensitiveRules } from '../../api/policy';
import type { ApiListItem } from '../../api/types';
import { Icon } from '../../components/Icon';
import { cn } from '@/lib/utils';
import { DASH, lookClass, sensitiveLook } from './display';
import { LookText } from './look';
import { useInventoryT } from './words';

type Phrase = readonly [string, Record<string, string | number>?];
export interface StateNote {
  what: Phrase[];
  todo: string;
}

const MISSING: Record<'spec' | 'code', string> = { spec: 'Not in the spec', code: 'Not in the code' };

// The two lines of the hover note, or null when a dash has nothing to say (found everywhere it should be).
export function stateNote(a: Pick<ApiListItem, 'state' | 'sources'> & Partial<Pick<ApiListItem, 'usage' | 'deprecated'>>): StateNote | null {
  const { value, missing, days, basis } = a.state;
  // Zombie because it is marked deprecated and still called (12-16): its callers have not moved yet.
  if (value === 'zombie' && a.deprecated?.length && (a.usage?.calls ?? 0) > 0) {
    return { what: [['Marked deprecated, still called']], todo: 'Move its callers to the replacement, then remove it' };
  }
  if (!value && a.state.scope_status === 'mixed') {
    return { what: [['State varies by environment']], todo: 'Review the deployment evidence' };
  }
  if (!value && a.usage?.reason === 'route_not_found') {
    return { what: [[MISSING.code], ['Only 404 or 405 responses were observed.']], todo: 'Review the deployment evidence' };
  }
  if (!value && a.state.hold === 'observation_too_short') {
    const window = a.state.service_log_window;
    return { what: [['Service logs cover less than the minimum observation period'],
      ...(window?.first_seen && window.last_seen ? [['Service logs from {start} to {end}', { start: window.first_seen, end: window.last_seen }] as Phrase] : [])],
      todo: 'Wait for more logs, or lower the minimum in Access Scope' };
  }
  if (!value && a.state.scope_status === 'unconfirmed') {
    return { what: [['Insufficient scoped evidence']], todo: 'Review the deployment evidence' };
  }
  const gaps = (['spec', 'code'] as const).filter(place => missing.includes(place));
  const what: Phrase[] = gaps.map(place => [MISSING[place]]);
  if (value === 'zombie') {
    // Never called: no number of days, only that no call was ever seen. Called before: days since that call.
    what.push(a.usage?.reason === 'route_not_found' ? ['Only 404 or 405 responses were observed.']
      : days === null ? ['No call records'] : ['Last call {n} days ago', { n: days }]);
    const window = a.state.service_log_window;
    if (window?.first_seen && window.last_seen) {
      what.push(['Service logs from {start} to {end}', { start: window.first_seen, end: window.last_seen }]);
    }
    const todo = gaps.includes('code') ? 'Check whether to remove it from the spec'
      : gaps.includes('spec') ? 'Check whether to remove it from the code' : 'Check whether this API is still used';
    return { what, todo };
  }
  if (value === 'shadow') {
    return { what: what.length ? what : [[MISSING.spec]], todo: gaps.includes('code') ? 'Check the code scan results' : 'Add it to the spec' };
  }
  if (missing.includes('log')) return { what: [['No logs']], todo: 'Connect the logs' };
  if (!basis) return { what: [['No spec or code']], todo: 'Connect a spec or code' };
  if (a.sources.spec && gaps.includes('code')) return { what: [[MISSING.code]], todo: 'Check the code directly' };
  return null;
}

function NoteTip({ note, children }: { note: StateNote; children: ReactElement }) {
  const t = useInventoryT();
  return (
    <Tooltip>
      <TooltipTrigger asChild tabIndex={0} className="cursor-help">{children}</TooltipTrigger>
      <TooltipContent className="max-w-[320px]">
        <span className="block font-semibold">{note.what.map(([en, vars]) => t(en, vars)).join(', ')}</span>
        <span className="block">{t(note.todo)}</span>
      </TooltipContent>
    </Tooltip>
  );
}

export const STATE_LOOK = {
  shadow: { text: 'Shadow', tone: 'danger' },
  zombie: { text: 'Zombie', tone: 'caution' },
} as const;

export function StateCell({ a }: { a: ApiListItem }) {
  const t = useInventoryT();
  const note = stateNote(a);
  const value = a.state.value;
  if (value) {
    const badge = <span className={lookClass(STATE_LOOK[value])} data-api-state={value}>{t(STATE_LOOK[value].text)}</span>;
    return note ? <NoteTip note={note}>{badge}</NoteTip> : badge;
  }
  if (!note) return <span className="text-faint" data-api-state="none">{DASH}</span>;
  return (
    <NoteTip note={note}>
      <span className="inline-flex items-center gap-1 text-faint" data-api-state="none">
        {DASH}
        <Icon name="info" className="size-3.5" />
      </span>
    </NoteTip>
  );
}

// API details: the same state and note, written out instead of on hover.
export function StateDetail({ api }: { api: Pick<ApiListItem, 'state' | 'sources'> & Partial<Pick<ApiListItem, 'usage' | 'deprecated'>> }) {
  const t = useInventoryT();
  const note = stateNote(api);
  const value = api.state.value;
  return (
    <div data-api-state={value ?? 'none'}>
      {value ? <span className={lookClass(STATE_LOOK[value])}>{t(STATE_LOOK[value].text)}</span> : <span className="text-faint">{DASH}</span>}
      {note && <div className="mt-1 text-[13px] text-muted-foreground">
        <div>{note.what.map(([en, vars]) => t(en, vars)).join(', ')}</div>
        <div>{t(note.todo)}</div>
      </div>}
    </div>
  );
}

// Deprecated (12-16): where the mark was found, and whether the API is still called. Not a state: Shadow and
// Zombie stay as they are. Still called means the callers have not moved to the replacement yet.
const DEPRECATED_SOURCE: Record<'spec' | 'code', string> = { spec: 'Spec', code: 'Code' };

export function deprecatedNote(a: Pick<ApiListItem, 'deprecated' | 'usage'>): { text: string; hint: string } {
  const where = [...new Set(a.deprecated.map(mark => mark.source))].map(source => DEPRECATED_SOURCE[source]);
  return a.usage.calls > 0
    ? { text: 'Deprecated, still called', hint: where.join(', ') }
    : { text: 'Deprecated', hint: where.join(', ') };
}

export function DeprecatedTag({ a }: { a: Pick<ApiListItem, 'deprecated' | 'usage'> }) {
  const t = useInventoryT();
  const note = deprecatedNote(a);
  const called = a.usage.calls > 0;
  return (
    <span className={cn('mt-0.5 w-fit rounded-sm px-1.5 text-[12.5px]', called ? 'bg-amber-bg text-amber' : 'bg-muted text-muted-foreground')}
      data-deprecated={called ? 'called' : 'idle'}
      title={`${t('Marked deprecated in')}: ${note.hint.split(', ').map(w => t(w)).join(', ')}`}>
      {t(note.text)}
    </span>
  );
}

export type Category = 'personal' | 'financial' | 'credential' | 'other';
const CATEGORIES: { key: Category; label: string; icon: LucideIcon }[] = [
  { key: 'personal', label: 'Personal data', icon: UserRound },
  { key: 'financial', label: 'Financial data', icon: CreditCard },
  { key: 'credential', label: 'Authentication data', icon: KeyRound },
  // A label the data type rules do not list (an old run, a type removed since): kept visible, never dropped.
  { key: 'other', label: 'Other sensitive data', icon: Shapes },
];

// Label (or type id) to category, from the data type rules. Upper case keys: labels come as NAME or name.
export function useLabelCategories(): Map<string, Category> {
  const rules = usePolicyGet<SensitiveRules>('/rules/sensitive');
  const map = new Map<string, Category>();
  for (const type of rules.data?.types ?? []) {
    const category = (['personal', 'financial', 'credential'] as const).find(c => c === type.category) ?? 'other';
    map.set(type.label.toUpperCase(), category);
    map.set(type.id.toUpperCase(), category);
  }
  return map;
}

// The labels by category, in the order above; categories with no label left out.
export function groupLabels(labels: readonly string[], categories: Map<string, Category>) {
  return CATEGORIES.map(c => ({ ...c, labels: labels.filter(l => (categories.get(l.toUpperCase()) ?? 'other') === c.key) }))
    .filter(c => c.labels.length > 0);
}

export function SensitiveIcons({ a, categories }: { a: ApiListItem; categories: Map<string, Category> }) {
  const t = useInventoryT();
  const look = sensitiveLook(a);
  // No icon: a dash, with why on hover (nothing found, not analysed yet, analysis partial).
  if ('empty' in look) return <LookText look={{ text: DASH, tone: 'quiet', hint: look.empty.hint ?? look.empty.text }} />;
  const groups = groupLabels(a.sensitive_labels, categories);
  return (
    <span className="inline-flex items-center gap-1.5" data-sensitive="">
      {groups.map(({ key, label, icon: Glyph, labels }) => (
        <Tooltip key={key}>
          <TooltipTrigger asChild tabIndex={0} className="cursor-help">
            <span className={cn('grid size-6 place-items-center rounded-sm bg-danger-bg text-danger')} aria-label={`${t(label)}: ${labels.join(', ')}`} data-category={key}>
              <Glyph className="size-3.5" strokeWidth={2} />
            </span>
          </TooltipTrigger>
          <TooltipContent className="max-w-[320px]">
            <span className="block font-semibold">{t(label)}</span>
            <span className="block font-mono text-[12.5px]">{labels.join(', ')}</span>
          </TooltipContent>
        </Tooltip>
      ))}
    </span>
  );
}
