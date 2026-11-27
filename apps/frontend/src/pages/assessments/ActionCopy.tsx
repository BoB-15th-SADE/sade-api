import { useEffect, useRef, useState } from 'react';
import { Dialog } from 'radix-ui';
import { Check, Copy, X } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { useT } from '../../i18n/i18n';

// One copy button. "Copied" shows inside the button for a moment, at a fixed width, so nothing beside it moves.
export function ActionCopy({ message, label }: { message: string; label: string }) {
  const t = useT(), [copiedMessage, setCopiedMessage] = useState<string | null>(null), [manual, setManual] = useState(false);
  const copied = copiedMessage === message;
  const textarea = useRef<HTMLTextAreaElement>(null);
  useEffect(() => {
    if (!copied) return;
    const timer = setTimeout(() => setCopiedMessage(null), 2500);
    return () => clearTimeout(timer);
  }, [copied]);
  const copy = async () => {
    try {
      if (!navigator.clipboard?.writeText) throw new Error('clipboard unavailable');
      await navigator.clipboard.writeText(message);
      setCopiedMessage(message);
    } catch {
      setManual(true);
    }
  };
  return <>
    <Button variant="outline" size="sm" className="min-w-[7.5rem] justify-center" onClick={() => { setCopiedMessage(null); void copy(); }} aria-label={label} title={label}>
      {copied ? <Check className="size-3.5" /> : <Copy className="size-3.5" />}{t(copied ? 'Copied' : 'Copy')}
    </Button>
    <span className="sr-only" role="status">{copied ? t('Copied. Review before sending.') : ''}</span>
    <Dialog.Root open={manual} onOpenChange={setManual}><Dialog.Portal>
      <Dialog.Overlay className="fixed inset-0 z-50 bg-black/35" />
      <Dialog.Content className="fixed top-1/2 left-1/2 z-50 w-[min(680px,calc(100vw-32px))] -translate-x-1/2 -translate-y-1/2 border bg-card p-5 shadow-xl">
        <div className="flex items-center justify-between gap-3"><Dialog.Title className="text-base font-semibold">{t('Copy the message manually')}</Dialog.Title><Dialog.Close asChild><Button variant="ghost" size="icon" aria-label={t('Close')}><X /></Button></Dialog.Close></div>
        <Dialog.Description className="mt-2 text-sm text-muted-foreground">{t('Clipboard access is unavailable. Select the text below and copy it.')}</Dialog.Description>
        <textarea ref={textarea} readOnly value={message} aria-label={t('Message to copy')} className="mt-4 h-72 w-full resize-y border border-input bg-background p-3 text-sm" onFocus={e => e.currentTarget.select()} />
        <div className="mt-3 flex justify-end"><Button variant="outline" onClick={() => { textarea.current?.focus(); textarea.current?.select(); }}>{t('Select all')}</Button></div>
      </Dialog.Content>
    </Dialog.Portal></Dialog.Root>
  </>;
}
