import { cn } from '@/lib/utils';

// Stroke icons carried over from the old dashboard (app.js iconPaths).
const PATHS = {
  home: 'm3 10 9-7 9 7 M5 9v12h14V9 M9 21v-7h6v7',
  box: 'M12 2.75 20 7.38v9.24L12 21.25 4 16.62V7.38z M4 7.38l8 4.62 8-4.62 M12 12v9.25',
  plug: 'M12 22v-5 M9 8V2 M15 8V2 M18 8v5a4 4 0 0 1-4 4h-4a4 4 0 0 1-4-4V8z',
  graph: 'M3 6a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0 -5 0 M16 6a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0 -5 0 M9.5 18a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0 -5 0 M8 6h8 M6.6 8.2l4.2 7.6 M17.4 8.2l-4.2 7.6',
  settings: 'M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6 M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-2.8 1.2V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-2.9-1.2l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1A1.7 1.7 0 0 0 3.1 14H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.2-2.9l-.1-.1A2 2 0 1 1 7 4.2l.1.1A1.7 1.7 0 0 0 10 3.1V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 2.9 1.2l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1A1.7 1.7 0 0 0 20.9 10H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1',
  search: 'M20 20l-4.5-4.5 M17 10.5a6.5 6.5 0 1 1-13 0 6.5 6.5 0 0 1 13 0',
  scan: 'M4 8V6a2 2 0 0 1 2-2h2 M16 4h2a2 2 0 0 1 2 2v2 M20 16v2a2 2 0 0 1-2 2h-2 M8 20H6a2 2 0 0 1-2-2v-2 M7 12h10',
  policy: 'M5 3h9l5 5v13H5z M14 3v6h5 M8.5 12.5h7 M8.5 16h7 M8.5 9h3',
  info: 'M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0 M12 11v5 M12 8h.01',
  refresh: 'M20 7a9 9 0 1 0 1 8 M20 2v5h-5',
  back: 'M19 12H5 M11 18l-6-6 6-6',
  flag: 'M5 21V4 M5 4h12l-2.5 4 2.5 4H5',
  alert: 'M12 3 2 20h20z M12 10v4 M12 17h.01',
  chevron: 'm9 6 6 6-6 6',
  user: 'M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8 M4 21c1.2-4 4.3-6 8-6s6.8 2 8 6',
  database: 'M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3 M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6 M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3',
  server: 'M4 3h16v7H4z M4 14h16v7H4z M8 6.5h.01 M8 17.5h.01',
  globe: 'M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0 M3 12h18 M12 3a14 14 0 0 1 0 18 M12 3a14 14 0 0 0 0 18',
  close: 'M18 6 6 18 M6 6l12 12',
  plus: 'M12 5v14 M5 12h14',
  minus: 'M5 12h14',
  fit: 'M4 9V4h5 M20 9V4h-5 M4 15v5h5 M20 15v5h-5',
  gateway: 'M3 5h18v14H3z M7 9.5h6 M7 14.5h3 M14 12h5 M16.5 9.5 19 12l-2.5 2.5',
  filter: 'M4 5h16 M7 12h10 M10 19h4',
  enter: 'M10 17l5-5-5-5 M15 12H3 M14 4h5a1 1 0 0 1 1 1v14a1 1 0 0 1-1 1h-5',
  shield: 'M12 3 20 6v6c0 4.8-3.4 8-8 9-4.6-1-8-4.2-8-9V6z M12 8v5 M12 16h.01',
  assess: 'M12 3 20 6v6c0 4.8-3.4 8-8 9-4.6-1-8-4.2-8-9V6z M8.5 12l2.5 2.5 4.5-4.5',
  sun: 'M12 16a4 4 0 1 0 0-8 4 4 0 0 0 0 8 M12 2v2 M12 20v2 M4.9 4.9l1.4 1.4 M17.7 17.7l1.4 1.4 M2 12h2 M20 12h2 M4.9 19.1l1.4-1.4 M17.7 6.3l1.4-1.4',
  moon: 'M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5z',
  sort: 'M8 9.5l4-4 4 4 M8 14.5l4 4 4-4',
  check: 'M5 12.5 9.5 17 19 7.5',
  expand: 'M14 4h6v6 M20 4l-7 7 M10 20H4v-6 M4 20l7-7',
  download: 'M12 4v11 M7 10l5 5 5-5 M5 20h14',
} as const;

export type IconName = keyof typeof PATHS | 'sade';

export function Icon({ name, className }: { name: IconName; className?: string }) {
  if (name === 'sade') return <svg className={cn('size-4 flex-none', className)} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.7} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d="m14 4.2 7-2.9-1.8 6.8 M18.5 7.5c-1-1.7-2.8-2.1-5.9-2.1-3.8 0-7 2.1-7 5.3 0 3.1 2.5 4.1 6.2 4.7l2.7.6c2 .5 2.1 2.3.3 2.9-2.2.8-3.9 0-4.7-1-1.6-1.9-4.6-.7-4.6 1.3 0 2.9 3.5 4 6.9 4 4.3 0 7.3-1.9 7.3-5 0-3.4-2.2-5-6.6-5.6l-2.3-.4c-.8-.1-1-.6-.4-.9l4.1.3c4.3.2 5.5-1.4 4-4.1Z" />
    <circle cx={11.8} cy={8.8} r={.85} fill="currentColor" stroke="none" /><circle cx={15.2} cy={8.8} r={.85} fill="currentColor" stroke="none" />
  </svg>;
  return (
    <svg
      className={cn('size-4 flex-none', className)}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.7}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d={PATHS[name]} />
    </svg>
  );
}
