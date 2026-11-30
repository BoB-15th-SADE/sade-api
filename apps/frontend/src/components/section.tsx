// Layout pieces every screen shares: a titled block (the title sits above a plain bordered box), and a label / value list.
// A block inside another block's box has no box of its own: its title lines up with the box's inner padding.
import { createContext, useContext, type ReactNode } from 'react';
import { cn } from '@/lib/utils';

const InBox = createContext(false);

// `fill`: the block takes the rest of the page height, so a screen with a map or a long list fits without the page
// scrolling. Give it a min height for small screens.
export function Section({ title, aside, children, className, fill = false }: { title?: ReactNode; aside?: ReactNode; children: ReactNode; className?: string; fill?: boolean }) {
  const nested = useContext(InBox);
  if (nested)
    return (
      <section className={cn('min-w-0 border-t border-line first:border-t-0', className)}>
        {title && (
          <div className="flex min-h-7 items-center justify-between gap-3 px-5 pt-4 pb-1">
            <h2 className="text-[15px] font-bold">{title}</h2>
            {aside}
          </div>
        )}
        {children}
      </section>
    );
  return (
    <section className={cn('min-w-0', fill && 'flex grow basis-0 flex-col', className)}>
      {title && (
        <div className="mb-2 flex min-h-7 items-center justify-between gap-3">
          <h2 className="text-[16px] font-bold">{title}</h2>
          {aside}
        </div>
      )}
      <div className={cn('min-w-0 border border-line bg-card', fill && 'flex min-h-0 flex-1 flex-col')}><InBox.Provider value>{children}</InBox.Provider></div>
    </section>
  );
}

export function SectionBody({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={cn('flex flex-col gap-1.5 px-5 py-3.5', className)}>{children}</div>;
}

// `lined`: a table look, lines between cells only and centred labels (API details, 11-11). The label column has
// one width, so lists stacked in a section line up as one table.
export function KeyValueList({ children, lined = false }: { children: ReactNode; lined?: boolean }) {
  return (
    <dl
      className={cn(
        'm-0 grid',
        lined
          ? 'grid-cols-[140px_1fr] [&>dd]:border-b [&>dd]:border-line [&>dd]:px-4 [&>dd]:py-2.5 [&>dt]:border-r [&>dt]:border-b [&>dt]:border-line [&>dt]:px-5 [&>dt]:py-2.5 [&>dt]:text-center [&>*:nth-last-child(-n+2)]:border-b-0'
          : 'grid-cols-[minmax(120px,max-content)_1fr] gap-x-5 gap-y-2.5 px-5 py-3.5',
      )}
    >
      {children}
    </dl>
  );
}

// `label` may be a node (an auth tag) when the label itself carries meaning.
export function KeyValue({ label, children, className, strongLabel = false }: { label: ReactNode; children: ReactNode; className?: string; strongLabel?: boolean }) {
  return (
    <>
      <dt className={cn('text-[14px]', strongLabel ? 'text-foreground' : 'text-muted-foreground')}>{label}</dt>
      <dd className={cn('m-0 min-w-0 [overflow-wrap:anywhere]', className)}>{children}</dd>
    </>
  );
}
