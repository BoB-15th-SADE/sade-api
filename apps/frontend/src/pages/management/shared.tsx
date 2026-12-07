import type { ReactNode } from 'react';
import { Dialog as Primitive } from 'radix-ui';
import { useT } from '../../i18n/i18n';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';
import { Icon } from '../../components/Icon';

export function Editor({ title, onClose, children, closeDisabled = false }: { title: string; onClose: () => void; children: ReactNode; closeDisabled?: boolean }) {
  const t = useT();
  return <Primitive.Root open onOpenChange={open => { if (!open && !closeDisabled) onClose(); }}>
    <Primitive.Portal>
      <Primitive.Overlay className="fixed inset-0 z-50 bg-black/25" />
      <Primitive.Content aria-describedby={undefined} className="fixed left-1/2 top-1/2 z-50 flex max-h-[90vh] w-[min(760px,94vw)] -translate-x-1/2 -translate-y-1/2 flex-col rounded-lg border bg-card shadow-xl">
        <div className="flex items-center justify-between border-b px-5 py-4">
          <Primitive.Title className="text-lg font-semibold">{t(title)}</Primitive.Title>
          <Button variant="ghost" size="icon" aria-label={t('Close')} disabled={closeDisabled} onClick={onClose}><Icon name="close" /></Button>
        </div>
        <div className="overflow-auto p-5">{children}</div>
      </Primitive.Content>
    </Primitive.Portal>
  </Primitive.Root>;
}
export function Field({ label, children }: { label: string; children: ReactNode }) {
  const t = useT();
  return <label className="flex flex-col gap-1.5 text-sm"><span className="font-medium">{t(label)}</span>{children}</label>;
}
export function Note({ children, error = false }: { children: ReactNode; error?: boolean }) {
  return <div role={error ? 'alert' : 'status'} className={cn('rounded-md px-4 py-3 text-[14px]', error ? 'border-error-border bg-error-bg text-danger' : 'bg-sunk text-muted-foreground')}>{children}</div>;
}
export function JsonView({ value }: { value: unknown }) {
  return <pre className="max-h-[55vh] overflow-auto rounded-lg bg-sunk p-4 font-mono text-xs whitespace-pre-wrap [overflow-wrap:anywhere]">{JSON.stringify(value, null, 2)}</pre>;
}
export function Download({ href, name }: { href: string; name: string }) {
  return <a className="font-mono text-xs text-primary-text underline underline-offset-4" href={href} target="_blank" rel="noreferrer">{name}</a>;
}

export function Summary({ items }: { items: [string, string | number][] }) {
  return <div className="grid grid-cols-2 divide-x divide-line border-b border-line bg-card md:flex">{items.map(([label,value]) => <div key={label} className="min-w-0 flex-1 px-5 py-4"><p className="text-xs text-muted-foreground">{label}</p><p className="mt-1 text-[24px] font-semibold tabular-nums">{value}</p></div>)}</div>;
}
