import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import './styles/index.css';
import { applyTheme, initialTheme } from './lib/theme';

applyTheme(initialTheme());

// After a new build the old screen files are gone; a tab opened before it reloads once to get the new ones.
window.addEventListener('vite:preloadError', event => {
  try {
    if (sessionStorage.getItem('sade.reloaded') === location.href) return;
    sessionStorage.setItem('sade.reloaded', location.href);
  } catch {
    return;
  }
  event.preventDefault();
  location.reload();
});

// Old links use #inventory; the router reads #/inventory. Rewrite, then let the router re-read the address.
function normalizeHash() {
  const { hash } = window.location;
  if (hash.length > 1 && !hash.startsWith('#/')) {
    history.replaceState(history.state, '', `#/${hash.slice(1)}`);
    return true;
  }
  return false;
}

async function start() {
  normalizeHash();
  window.addEventListener('hashchange', () => {
    if (normalizeHash()) window.dispatchEvent(new PopStateEvent('popstate', { state: history.state }));
  });
  const root = createRoot(document.getElementById('root')!);
  if (__SADE_MOCKS__) {
    const { startMocks } = await import('./mocks/browser');
    await startMocks();
  }
  const { App, createQueryClient } = await import('./App');
  root.render(
    <StrictMode>
      <App queryClient={createQueryClient()} />
    </StrictMode>,
  );
}

void start();
