// The Section card for the Overview, with a title row that wraps: on a phone the title and its links or
// tabs go on two lines instead of pushing the page sideways. Same props and look as components/section.
// When the grid gives the card a fixed height, the body scrolls inside it instead of growing the row.
import type { ReactNode } from 'react';
import { cn } from '@/lib/utils';

export function Card({ title, aside, children, className }: { title?: ReactNode; aside?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={cn('flex min-w-0 flex-col rounded-lg border bg-card shadow-card', className)}>
      {title && (
        <div className="flex shrink-0 flex-wrap items-center justify-between gap-x-3 gap-y-2 border-b border-line px-5 py-3">
          <h2 className="min-w-0 text-[16px] font-semibold">{title}</h2>
          {aside}
        </div>
      )}
      <div className="min-h-0 flex-1 overflow-y-auto">{children}</div>
    </section>
  );
}
