// The Inventory filter bar. The main filters are always there as "Name ▾" buttons; "More filters" lists the
// others by name, and a picked one joins the bar. A filter with values shows them in blue ("Method: GET, POST"),
// and its menu lists the values this run has, with how many APIs have each.
import { Icon } from '../../components/Icon';
import { useT } from '../../i18n/i18n';
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { cn } from '@/lib/utils';

export interface FilterOption {
  value: string;
  label: string;
  count?: number;
  mono?: boolean;
}

export interface FilterSection {
  label?: string;
  options: FilterOption[];
  selected: string[];
  onToggle: (value: string) => void;
}

// Picked values on the button: the first two, then +N.
function picked(sections: FilterSection[]) {
  const labels = sections.flatMap(s => s.options.filter(o => s.selected.includes(o.value)).map(o => o.label));
  return labels.length > 2 ? `${labels.slice(0, 2).join(', ')} +${labels.length - 2}` : labels.join(', ');
}

export function FilterMenu({ label, sections, pinned = false, onRemove }: {
  label: string;
  sections: FilterSection[];
  // Always on the bar: its menu offers "Clear selection" (only when something is picked) instead of "Remove filter".
  pinned?: boolean;
  // Clears the values, and takes a filter that is not pinned off the bar.
  onRemove: () => void;
}) {
  const t = useT();
  const on = sections.some(s => s.selected.length > 0);
  const shown = picked(sections);
  const empty = sections.every(s => s.options.length === 0);
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <button
          type="button"
          className={cn('inline-flex h-8 max-w-[280px] items-center gap-1.5 rounded-md border px-2.5 text-[14px] text-foreground hover:bg-hover data-[state=open]:bg-hover',
            on ? 'border-primary-text/40 bg-sel' : 'border-line')}
        >
          <span className="truncate">
            {label}
            {on && shown && <span className="font-medium text-primary-text">: {shown}</span>}
          </span>
          <Icon name="chevron" className="size-3 flex-none rotate-90 text-muted-foreground" />
        </button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="start" className="max-h-[420px] min-w-[200px] overflow-y-auto">
        {sections.map((s, i) => (
          <div key={i}>
            {i > 0 && <DropdownMenuSeparator />}
            {s.label && <DropdownMenuLabel>{s.label}</DropdownMenuLabel>}
            {s.options.map(o => (
              <DropdownMenuCheckboxItem key={o.value} checked={s.selected.includes(o.value)} onCheckedChange={() => s.onToggle(o.value)} onSelect={e => e.preventDefault()}>
                <span className={cn('flex-1', o.mono && 'font-mono')}>{o.label}</span>
                {o.count !== undefined && <span className="ml-4 text-xs text-faint tabular-nums">{o.count.toLocaleString('en-US')}</span>}
              </DropdownMenuCheckboxItem>
            ))}
          </div>
        ))}
        {empty && <DropdownMenuItem disabled>{t('No values in this run')}</DropdownMenuItem>}
        {(!pinned || on) && <>
          <DropdownMenuSeparator />
          <DropdownMenuItem onSelect={onRemove}>{t(pinned ? 'Clear selection' : 'Remove filter')}</DropdownMenuItem>
        </>}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

// "More filters": the filters not on the bar yet, by name.
export function AddFilter({ options, onAdd }: { options: { key: string; label: string }[]; onAdd: (key: string) => void }) {
  const t = useT();
  if (!options.length) return null;
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <button
          type="button"
          className="inline-flex h-7 items-center gap-1 rounded-md border px-2.5 text-[13.5px] text-muted-foreground hover:bg-hover hover:text-foreground data-[state=open]:bg-hover"
        >
          <Icon name="plus" className="size-3.5" />
          {t('More filters')}
        </button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="start" className="min-w-[180px]">
        {options.map(o => (
          <DropdownMenuItem key={o.key} onSelect={() => onAdd(o.key)}>
            {o.label}
          </DropdownMenuItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
