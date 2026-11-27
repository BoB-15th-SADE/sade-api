// Filters that live in a table header: the column name opens a menu of its values, or a date range.
// An active filter shows a filled icon; the header text stays the column name.
import type { ReactNode } from 'react';
import { Popover } from 'radix-ui';
import { ListFilterIcon } from 'lucide-react';
import { useT } from '../../i18n/i18n';
import { DropdownMenu, DropdownMenuCheckboxItem, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from '@/components/ui/dropdown-menu';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { cn } from '@/lib/utils';

export interface ColumnOption { value: string; label: ReactNode; count: number; mono?: boolean }
export interface DateRange { from: string; to: string }

const trigger = 'inline-flex items-center gap-1 rounded-sm px-1.5 py-1 -mx-1.5 font-[inherit] text-[inherit] hover:bg-hover hover:text-foreground data-[state=open]:bg-hover data-[state=open]:text-foreground';

function Label({ label, on }: { label: string; on: boolean }) {
  return <><span className={cn(on && 'text-primary-text')}>{label}</span><ListFilterIcon aria-hidden className={cn('size-3.5', on ? 'text-primary-text' : 'text-faint')} strokeWidth={on ? 2.5 : 2} /></>;
}

export function ColumnFilter({ label, options, selected, onChange }: { label: string; options: ColumnOption[]; selected: string[]; onChange: (values: string[]) => void }) {
  const t = useT();
  return <DropdownMenu>
    <DropdownMenuTrigger className={trigger}><Label label={label} on={selected.length > 0} /></DropdownMenuTrigger>
    <DropdownMenuContent align="center" className="max-h-80 min-w-44 overflow-y-auto">
      {options.map(o => <DropdownMenuCheckboxItem key={o.value} checked={selected.includes(o.value)} onSelect={e => e.preventDefault()} onCheckedChange={on => onChange(on ? [...selected, o.value] : selected.filter(v => v !== o.value))}>
        <span className={cn('flex-1', o.mono && 'font-mono text-xs')}>{o.label}</span><span className="ml-4 text-xs tabular-nums text-faint">{o.count}</span>
      </DropdownMenuCheckboxItem>)}
      {!options.length && <DropdownMenuItem disabled>{t('No values')}</DropdownMenuItem>}
      {selected.length > 0 && <><DropdownMenuSeparator /><DropdownMenuItem onSelect={() => onChange([])}>{t('Clear filter')}</DropdownMenuItem></>}
    </DropdownMenuContent>
  </DropdownMenu>;
}

export const localDay = (value: string | Date) => { const d = new Date(value); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`; };
const daysAgo = (n: number) => { const d = new Date(); d.setDate(d.getDate() - n); return localDay(d); };
export const inRange = (value: string | null | undefined, range: DateRange) => {
  if (!range.from && !range.to) return true;
  if (!value) return false;
  const day = localDay(value);
  return (!range.from || day >= range.from) && (!range.to || day <= range.to);
};

export function DateRangeFilter({ label, range, onChange }: { label: string; range: DateRange; onChange: (range: DateRange) => void }) {
  const t = useT(), on = !!(range.from || range.to);
  const presets: [string, DateRange][] = [['Today', { from: daysAgo(0), to: '' }], ['Last 7 days', { from: daysAgo(6), to: '' }], ['Last 30 days', { from: daysAgo(29), to: '' }]];
  return <Popover.Root>
    <Popover.Trigger className={trigger}><Label label={label} on={on} /></Popover.Trigger>
    <Popover.Portal><Popover.Content align="center" sideOffset={4} className="z-50 grid w-64 gap-3 rounded-md border bg-popover p-3 text-sm text-popover-foreground shadow-md">
      <div className="flex flex-wrap gap-1.5">{presets.map(([name, value]) => <Button key={name} size="sm" variant={range.from === value.from && !range.to ? 'secondary' : 'outline'} className="h-7 px-2 text-xs" onClick={() => onChange(value)}>{t(name)}</Button>)}</div>
      <label className="grid gap-1 text-xs text-muted-foreground">{t('From')}<Input type="date" aria-label={t('From')} value={range.from} max={range.to || undefined} onChange={e => onChange({ ...range, from: e.target.value })} /></label>
      <label className="grid gap-1 text-xs text-muted-foreground">{t('To')}<Input type="date" aria-label={t('To')} value={range.to} min={range.from || undefined} onChange={e => onChange({ ...range, to: e.target.value })} /></label>
      {on && <Button size="sm" variant="ghost" className="justify-self-end" onClick={() => onChange({ from: '', to: '' })}>{t('Clear filter')}</Button>}
    </Popover.Content></Popover.Portal>
  </Popover.Root>;
}
