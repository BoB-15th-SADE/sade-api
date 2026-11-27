// shadcn Tabs in the SADE look: an underline on a full-width rule, the accent colour on the active tab.
import type { ComponentProps } from 'react';
import { TabsList, TabsTrigger } from '@/components/ui/tabs';
import { cn } from '@/lib/utils';

export function PageTabsList({ className, ...props }: ComponentProps<typeof TabsList>) {
  return (
    <TabsList
      variant="line"
      className={cn(
        'h-auto w-full justify-start gap-6 rounded-none border-b bg-transparent p-0 px-5 group-data-[orientation=horizontal]/tabs:h-auto',
        className,
      )}
      {...props}
    />
  );
}

export function PageTabsTrigger({ className, ...props }: ComponentProps<typeof TabsTrigger>) {
  return (
    <TabsTrigger
      className={cn(
        '-mb-px h-auto flex-none gap-1.5 rounded-none border-0 border-b-2 border-transparent px-0 pt-3 pb-2.5 text-sm font-normal text-muted-foreground shadow-none after:hidden hover:text-foreground',
        'data-[state=active]:border-brand data-[state=active]:font-semibold data-[state=active]:text-foreground data-[state=active]:shadow-none',
        className,
      )}
      {...props}
    />
  );
}

export function TabCount({ children }: { children: number | string }) {
  return <span className="text-[13.5px] font-normal text-muted-foreground tabular-nums">{children}</span>;
}
