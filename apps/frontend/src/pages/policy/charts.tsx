// Small hand-drawn SVG charts for the Overview. Colours come from theme classes (text-*) and reach the
// marks as currentColor, so they follow the theme tokens. Each chart carries an aria-label that says
// what the picture shows.
import { cn } from '@/lib/utils';

export const fmt = (n: number) => n.toLocaleString('en-US');
const two = (n: number) => String(n).padStart(2, '0');
// "2026-11-09" or an ISO time, as MM-DD.
export const shortDate = (iso: string) => {
  const d = new Date(iso.length === 10 ? `${iso}T00:00:00` : iso);
  return `${two(d.getMonth() + 1)}-${two(d.getDate())}`;
};

// Half circle filled to percent (0 to 100). The text under the arc is the caller's.
export function Gauge({ percent, label, className }: { percent: number; label: string; className?: string }) {
  const p = Math.max(0, Math.min(100, percent));
  const arc = 'M 20 100 A 80 80 0 0 1 180 100';
  return (
    <svg viewBox="0 0 200 112" className={cn('h-auto w-full max-w-[260px]', className)} role="img" aria-label={label}>
      <path d={arc} fill="none" stroke="currentColor" strokeWidth="16" strokeLinecap="round" pathLength={100} className="text-line" />
      {p > 0 && <path d={arc} fill="none" stroke="currentColor" strokeWidth="16" strokeLinecap="round" pathLength={100} strokeDasharray={`${p} 100`} className="text-brand" />}
      <text x="100" y="94" textAnchor="middle" fontSize="34" fontWeight="650" fill="currentColor" className="text-foreground tabular-nums">{`${Math.round(p)}%`}</text>
    </svg>
  );
}

// An area sparkline in the colour of its text class; the label says the trend in words.
export function Sparkline({ series, label, className }: { series: number[]; label: string; className?: string }) {
  const W = 120, H = 36, pad = 2;
  const max = Math.max(1, ...series), min = Math.min(0, ...series);
  const points = series.length > 1 ? series : [series[0] ?? 0, series[0] ?? 0];
  const x = (i: number) => (i / (points.length - 1)) * W;
  const y = (v: number) => pad + (H - 2 * pad) * (1 - (v - min) / (max - min || 1));
  const line = points.map((v, i) => `${i ? 'L' : 'M'} ${x(i).toFixed(1)} ${y(v).toFixed(1)}`).join(' ');
  return (
    <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" className={cn('h-10 w-full', className)} role="img" aria-label={label}>
      <path d={`${line} L ${W} ${H} L 0 ${H} Z`} fill="currentColor" fillOpacity="0.14" stroke="none" />
      <path d={line} fill="none" stroke="currentColor" strokeWidth="1.5" vectorEffect="non-scaling-stroke" strokeLinejoin="round" />
    </svg>
  );
}

export interface Line { name: string; values: number[]; className: string }

// Lines over days with a light grid. dates label the x axis; each day has a hover title.
export function LineChart({ dates, lines, label }: { dates: string[]; lines: Line[]; label: string }) {
  const W = 520, H = 170, PAD = { top: 10, right: 10, bottom: 22, left: 34 };
  const innerW = W - PAD.left - PAD.right, innerH = H - PAD.top - PAD.bottom;
  const max = Math.max(1, ...lines.flatMap(l => l.values));
  const n = Math.max(dates.length, 2);
  const x = (i: number) => PAD.left + (i / (n - 1)) * innerW;
  const y = (v: number) => PAD.top + innerH - (v / max) * innerH;
  const every = Math.max(1, Math.ceil(dates.length / 6));
  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="h-[180px] w-full" role="img" aria-label={label}>
      {[0, 0.5, 1].map(f => (
        <g key={f}>
          <line x1={PAD.left} x2={W - PAD.right} y1={y(max * f)} y2={y(max * f)} stroke="var(--color-line)" strokeDasharray={f ? '3 3' : undefined} />
          <text x={PAD.left - 6} y={y(max * f) + 4} textAnchor="end" fontSize="10" fill="var(--color-muted-foreground)">{fmt(Math.round(max * f))}</text>
        </g>
      ))}
      {dates.map((d, i) => i % every === 0 && (
        <text key={d} x={x(i)} y={H - 6} textAnchor="middle" fontSize="10" fill="var(--color-muted-foreground)">{shortDate(d)}</text>
      ))}
      {lines.map(l => (
        <polyline key={l.name} className={l.className} fill="none" stroke="currentColor" strokeWidth="2" strokeLinejoin="round"
          points={l.values.map((v, i) => `${x(i).toFixed(1)},${y(v).toFixed(1)}`).join(' ')} />
      ))}
      {dates.map((d, i) => (
        <rect key={d} x={x(i) - innerW / n / 2} y={PAD.top} width={innerW / n} height={innerH} fill="transparent">
          <title>{`${shortDate(d)}  ${lines.map(l => `${l.name} ${fmt(l.values[i] ?? 0)}`).join(', ')}`}</title>
        </rect>
      ))}
    </svg>
  );
}

// Horizontal bars as a list: name, bar, number. The row text reads on its own without the bar.
// max keeps one scale when the list is shown a page at a time.
export function BarList({ rows, label, max = Math.max(1, ...rows.map(r => r.value)) }: { rows: { name: string; value: number; text: string }[]; label: string; max?: number }) {
  return (
    <ul className="m-0 flex list-none flex-col gap-1.5 p-0" aria-label={label}>
      {rows.map(r => (
        <li key={r.name} className="grid h-5 grid-cols-[120px_minmax(0,1fr)_40px] items-center gap-3" aria-label={r.text}>
          <span className="truncate font-mono text-xs" aria-hidden>{r.name}</span>
          <span className="h-2.5 rounded-sm bg-sunk" aria-hidden>
            <span className="block h-full rounded-sm bg-brand opacity-75" style={{ width: `${(r.value / max) * 100}%` }} />
          </span>
          <span className="text-right text-[14px] tabular-nums" aria-hidden>{fmt(r.value)}</span>
        </li>
      ))}
    </ul>
  );
}
