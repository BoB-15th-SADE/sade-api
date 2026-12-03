import { demoRestrictionEvent, isPublicDemo } from './public-demo';

// Do not send visitors' credentials, filenames, or file contents to a public demo.
export async function dashboardFetch(url: string, init: RequestInit = {}) {
  const method = (init.method ?? 'GET').toUpperCase();
  const target = new URL(url, window.location.origin);
  if (!isPublicDemo() || ['GET', 'HEAD'].includes(method) && !new Headers(init.headers).has('Authorization') ||
      method === 'POST' && target.pathname === '/api/v1/demo/chat') return fetch(url, init);

  const response = await fetch(new URL('/api/v1/demo/restricted', window.location.origin).href, {
    method: 'POST', signal: init.signal, credentials: 'omit', redirect: 'error',
  });
  if (response.status === 403 && response.headers.get('X-SADE-Demo') === 'read-only') {
    const body = await response.clone().json().catch(() => null);
    if (typeof body?.repository === 'string') {
      const repository = URL.canParse(body.repository) ? new URL(body.repository) : null;
      if (repository?.protocol === 'https:' && repository.host === 'github.com' &&
          repository.pathname === '/BoB-15th-SADE/sade-api' && !repository.username && !repository.password &&
          !repository.search && !repository.hash) {
        window.dispatchEvent(new CustomEvent(demoRestrictionEvent, { detail: repository.href }));
      }
    }
  }
  return response;
}
