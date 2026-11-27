// Which API paths were answered by the fake API instead of the backend. The fake layer (mocks/browser.ts)
// records them; screens show a "Sample data" badge so fake numbers never pass for real ones.
import { useSyncExternalStore } from 'react';
import { Tag } from '../../components/values';
import { useT } from '../../i18n/i18n';

const sample = new Set<string>();
const listeners = new Set<() => void>();
let version = 0;
const emit = () => { version++; listeners.forEach(l => l()); };

// Paths are kept without the /api/v1 prefix: "/findings", "/policies/checks".
const key = (pathname: string) => pathname.replace(/^\/api\/v1/, '');

export function markSample(pathname: string, fake: boolean) {
  const k = key(pathname);
  if (fake === sample.has(k)) return;
  if (fake) sample.add(k); else sample.delete(k);
  emit();
}

const subscribe = (l: () => void) => { listeners.add(l); return () => { listeners.delete(l); }; };

// True when `path` (or, with `under`, anything below it) last came from the fake API.
export function useIsSample(path: string, under = false): boolean {
  useSyncExternalStore(subscribe, () => version);
  return sample.has(path) || (under && [...sample].some(p => p.startsWith(path + '/')));
}

// Only builds with the fake API can show it; production builds (SADE_UI_MOCKS=false) drop the badge code.
export function SampleBadge(props: { path: string; under?: boolean }) {
  return __SADE_MOCKS__ ? <DevSampleBadge {...props} /> : null;
}

function DevSampleBadge({ path, under = false }: { path: string; under?: boolean }) {
  const t = useT();
  return useIsSample(path, under) ? <Tag tone="amber" hint={t('The backend does not answer this yet. These numbers are made up for the demo.')}>{t('Sample data')}</Tag> : null;
}

export const resetSample = () => { sample.clear(); emit(); };
