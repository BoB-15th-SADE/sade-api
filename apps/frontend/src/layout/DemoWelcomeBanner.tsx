import { useEffect, useState } from 'react';
import { Icon } from '../components/Icon';
import { Button } from '../components/ui/button';
import { useT } from '../i18n/i18n';

const seenKey = 'sade.public-demo.welcome-seen';

export function DemoNoticeCopy({ repository, inline = false }: { repository: string; inline?: boolean }) {
  const t = useT();
  const [before, after] = t('To try SADE with your own data, get started on {github}.').split('{github}');
  return <>{t('Changes are not saved in this public demo.')}{inline ? ' ' : <br />}
    {before}<a className="text-primary-text underline underline-offset-2" href={repository} target="_blank" rel="noopener noreferrer">GitHub</a>{after}</>;
}

export function DemoWelcomeBanner() {
  const t = useT();
  const [visible, setVisible] = useState(() => {
    try { return localStorage.getItem(seenKey) !== '1'; } catch { return true; }
  });
  useEffect(() => {
    if (visible) {
      try { localStorage.setItem(seenKey, '1'); } catch { /* Storage may be disabled by the browser. */ }
    }
  }, [visible]);
  if (!visible) return null;
  return <section aria-label={t('Public demo')} className="flex items-center gap-3 border-b border-line bg-primary-soft py-3 pl-4 pr-2 text-foreground sm:pl-8 sm:pr-4 motion-safe:animate-in motion-safe:fade-in-0 motion-safe:slide-in-from-top-4 motion-safe:duration-300 motion-safe:ease-out">
    <Icon name="info" className="size-5 text-primary-text" />
    <p className="min-w-0 flex-1 text-sm leading-relaxed"><DemoNoticeCopy inline repository="/api/v1/demo/repository" /></p>
    <Button type="button" variant="ghost" size="icon-sm" aria-label={t('Close')} onClick={() => setVisible(false)}><Icon name="close" /></Button>
  </section>;
}
