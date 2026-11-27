import { Link } from 'react-router';
import { useState } from 'react';
import { motion, useReducedMotion } from 'motion/react';

export type CountRow = { name: string; value: number; href: string; color: string };
const count = (n: number) => n.toLocaleString('en-US');
const focus = 'rounded-sm focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring';

// Three disjoint distributions share a count legend and accessible, clickable segments.
export function CountChart({ rows, label, stacked = false, donut = false }: { rows: CountRow[]; label: string; stacked?: boolean; donut?: boolean }) {
  const total = rows.reduce((sum, row) => sum + row.value, 0);
  const max = Math.max(1, ...rows.map(row => row.value));
  const reduce = useReducedMotion(), [active, setActive] = useState<string | null>(null);
  let offset = 0;
  return <div role={stacked && !donut ? 'group' : undefined} aria-label={stacked && !donut ? label : undefined} className={'min-w-0 gap-5 px-5 py-5 ' + (donut ? 'grid grid-cols-[140px_minmax(0,1fr)] items-center max-[600px]:grid-cols-1' : 'flex flex-col')}>
    {donut && <svg viewBox="0 0 160 160" className="mx-auto size-36" role="group" aria-label={label}>
      <circle cx="80" cy="80" r="60" fill="none" stroke="var(--color-sunk)" strokeWidth="18" />
      {rows.filter(row => row.value > 0).map(row => {
        const size = row.value / total * 100, start = offset; offset += size;
        const position = (v: number) => [80 + 60 * Math.cos(v / 100 * Math.PI * 2 - Math.PI / 2), 80 + 60 * Math.sin(v / 100 * Math.PI * 2 - Math.PI / 2)];
        const a = position(start), b = position(start + size), mid = position(start + size / 2);
        const arc = size === 100 ? `M ${a} A 60 60 0 1 1 ${mid} A 60 60 0 1 1 ${b}` : `M ${a} A 60 60 0 ${size > 50 ? 1 : 0} 1 ${b}`;
        return <Link key={row.name} to={row.href} aria-label={row.name + ': ' + count(row.value)} className={focus} style={{ color: row.color }}
          onMouseEnter={() => setActive(row.name)} onMouseLeave={() => setActive(null)} onFocus={() => setActive(row.name)} onBlur={() => setActive(null)}>
          <title>{row.name + ': ' + count(row.value) + ' (' + Math.round(size) + '%)'}</title>
          <motion.path d={arc} fill="none" stroke="currentColor" strokeWidth="18" initial={reduce ? false : { pathLength: 0 }} animate={{ pathLength: 1, opacity: active && active !== row.name ? 0.25 : 1 }} transition={{ duration: reduce ? 0 : 0.65 }} />
        </Link>;
      })}
      <text x="80" y="88" textAnchor="middle" fontSize="25" fontWeight="600" fill="currentColor" className="text-foreground">{count(total)}</text>
    </svg>}
    <ul className="m-0 flex list-none flex-col gap-3 p-0" aria-label={label}>
      {rows.map(row => <li key={row.name} aria-label={row.name + ': ' + count(row.value)} className="min-w-0">
        <Link className={focus + ' flex items-center gap-3 rounded-md py-1 hover:bg-sunk hover:text-primary-text'} to={row.href} aria-label={row.name + ': ' + count(row.value)}
          onMouseEnter={() => setActive(row.name)} onMouseLeave={() => setActive(null)} onFocus={() => setActive(row.name)} onBlur={() => setActive(null)}>
          <span className={'flex min-w-0 items-center gap-2 text-[14px] ' + (donut ? 'flex-1' : 'w-28 shrink-0')}>
            <span aria-hidden="true" className="size-2.5 flex-none rounded-sm" style={{ backgroundColor: row.color }} />
            <span className="min-w-0 flex-1 truncate whitespace-nowrap" title={row.name}>{row.name}</span>
          </span>
          {!donut && <div className="h-3 min-w-0 flex-1 overflow-hidden rounded-sm bg-sunk" aria-hidden="true"><motion.div className="h-full rounded-sm" style={{ backgroundColor: row.color }} initial={reduce ? false : { width: 0 }} animate={{ width: (row.value / max * 100) + '%', opacity: active && active !== row.name ? 0.4 : 1 }} transition={{ duration: reduce ? 0 : 0.65 }} /></div>}
          <strong className="w-6 text-right text-[14px] tabular-nums font-semibold">{count(row.value)}</strong>
          {stacked && <span className="w-9 text-right text-[12px] tabular-nums text-muted-foreground" aria-hidden="true">{total ? Math.round(row.value / total * 100) : 0}%</span>}
        </Link>
      </li>)}
    </ul>
  </div>;
}
