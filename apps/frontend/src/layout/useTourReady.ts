import { useEffect, useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';

// Wait for first data, lazy page content, fonts and the graph layout. Background refreshes
// with usable cached data do not interrupt an explanation already on screen.
export function useTourReady(index: number, selector: string, pageMatches: boolean) {
  const client = useQueryClient();
  const [result, setResult] = useState<{ index: number; found: boolean } | null>(null);
  useEffect(() => {
    const content = document.getElementById('content');
    if (!content || !pageMatches) return;
    let frame = 0, active = true;
    let fontsReady = !document.fonts;
    function settled() {
      return fontsReady && document.readyState === 'complete' && document.visibilityState !== 'hidden' &&
        !content!.querySelector('[aria-busy="true"]') &&
        !client.isFetching({ predicate: query => query.isActive() && query.state.data === undefined });
    }
    function check() {
      if (!active || frame) return;
      frame = requestAnimationFrame(() => {
        frame = 0;
        if (!settled()) { setResult(null); return; }
        // React can commit the next Suspense boundary or subscribe to its query on the next paint.
        frame = requestAnimationFrame(() => {
          frame = 0;
          if (!settled()) { setResult(null); return; }
          const found = Boolean(document.querySelector(selector));
          setResult(prev => prev?.index === index && prev.found === found ? prev : { index, found });
        });
      });
    }
    const unsubscribe = client.getQueryCache().subscribe(check);
    const observer = new MutationObserver(check);
    observer.observe(content, { childList: true, subtree: true, attributes: true, attributeFilter: ['aria-busy'] });
    window.addEventListener('load', check);
    document.addEventListener('visibilitychange', check);
    document.fonts?.ready.then(() => { fontsReady = true; check(); });
    check();
    return () => {
      active = false;
      cancelAnimationFrame(frame);
      observer.disconnect();
      unsubscribe();
      window.removeEventListener('load', check);
      document.removeEventListener('visibilitychange', check);
    };
  }, [client, index, selector, pageMatches]);
  return pageMatches && result?.index === index ? result : null;
}
