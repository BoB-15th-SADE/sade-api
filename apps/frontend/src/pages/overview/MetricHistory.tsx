import { motion, useReducedMotion } from 'motion/react';
import { useEffect, useId, useState } from 'react';
import type { MetricHistoryPoint } from '../../api/types';
import { formatDate } from '../../components/values';
import { useT } from '../../i18n/i18n';

type Metric = 'apis' | 'priority_p1_p2' | 'external_access_apis' | 'sensitive_apis';

export function MetricHistory({ history, metric, label }: { history: MetricHistoryPoint[]; metric: Metric; label: string }) {
  if (history.length < 2 || history.some(point => point[metric] == null)) return null;
  return <HistoryLine history={history} metric={metric} label={label} />;
}

function HistoryLine({ history, metric, label }: { history: MetricHistoryPoint[]; metric: Metric; label: string }) {
  const t = useT(), reduce = useReducedMotion();
  const clip = useId(), [active, setActive] = useState<number | null>(null);
  const points = [...history].sort((a, b) => Date.parse(a.finished_at) - Date.parse(b.finished_at) || a.run_id.localeCompare(b.run_id)).slice(-5);
  useEffect(() => setActive(null), [history, metric]);
  const activePoint = active === null ? undefined : points[active];
  const max = Math.max(1, ...points.map(p => p[metric]));
  const x = (i: number) => 16 + i * 208 / Math.max(1, points.length - 1), y = (v: number) => 68 - v / max * 46;
  const line = points.map((p, i) => `${i ? 'L' : 'M'} ${x(i)} ${y(p[metric])}`).join(' ');
  const name = label + ': ' + t('Completed analysis history');
  return <div className="relative w-full text-chart-1">
    <svg viewBox="0 0 240 88" preserveAspectRatio="none" className="block h-[88px] w-full" role="img" aria-label={name}
      onPointerMove={event => {
        const box = event.currentTarget.getBoundingClientRect(), scale = box.width / 240;
        if (!scale) return;
        const position = (event.clientX - box.left) / scale;
        setActive(points.reduce((best, _, i) => Math.abs(x(i) - position) < Math.abs(x(best) - position) ? i : best, 0));
      }} onPointerLeave={() => setActive(null)}>
      <defs><clipPath id={clip}><motion.rect x="0" y="0" height="88" initial={reduce ? false : { width: 0 }} animate={{ width: 240 }} transition={{ duration: reduce ? 0 : 0.65, ease: 'easeOut' }} /></clipPath></defs>
      {[0, max].map(v => <g key={v} aria-hidden="true"><line x1="16" x2="224" y1={y(v)} y2={y(v)} stroke="currentColor" strokeOpacity="0.12" /></g>)}
      <path d={`${line} L ${x(points.length - 1)} 68 L 16 68 Z`} fill="currentColor" fillOpacity="0.09" clipPath={`url(#${clip})`} />
      <motion.path key={points.map(p => p.run_id + p[metric]).join(',')} d={line} fill="none" stroke="currentColor" strokeWidth="2" strokeLinejoin="round"
        initial={reduce ? false : { pathLength: 0 }} animate={{ pathLength: 1 }} transition={{ duration: reduce ? 0 : 0.65 }} />
      {points.map((p, i) => <g key={p.run_id}>
        {active === i && <line x1={x(i)} x2={x(i)} y1="8" y2="73" stroke="currentColor" strokeOpacity="0.3" strokeDasharray="3 3" />}
          <motion.circle cx={x(i)} cy={y(p[metric])} r={active === i ? 6 : 4} fill="var(--color-background)" stroke="currentColor" strokeWidth="2" tabIndex={0}
            initial={reduce ? false : { opacity: 0 }} animate={{ opacity: 1 }} transition={{ delay: reduce ? 0 : i * 0.09 }}
            onMouseEnter={() => setActive(i)} onMouseLeave={() => setActive(null)} onFocus={() => setActive(i)} onBlur={() => setActive(null)}
            aria-label={`${formatDate(p.finished_at)}: ${p[metric]}`} />
        <text x={x(i)} y={y(p[metric]) - 11} textAnchor="middle" fontSize="11" fontWeight="600" fill="currentColor" aria-hidden="true">{p[metric]}</text>
        <text x={x(i)} y="82" textAnchor="middle" fontSize="10" fill="currentColor" className="text-muted-foreground" aria-hidden="true">{formatDate(p.finished_at).slice(5, 10)}</text>
      </g>)}
    </svg>
    {activePoint && <div className="pointer-events-none absolute -top-4 right-0 z-10 whitespace-nowrap rounded-md border bg-popover px-2 py-1 text-[11px] text-popover-foreground shadow-sm" role="status">{formatDate(activePoint.finished_at)}: {activePoint[metric]}</div>}
  </div>;
}
