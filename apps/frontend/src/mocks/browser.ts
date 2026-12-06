import { getResponse } from 'msw';
import { isFlowDataset } from './flow';
import { chooseFlowDataset, handlers, markStale, publishNewRun } from './handlers';
import { overviewHandlers } from './overview';
import { policyHandlers } from './policy';
import { scopeHandlers } from './scope';
import { markSample } from '../pages/policy/sample';

// The fake API answers inside the page by wrapping fetch. A service worker is not used: the browser stops an
// idle worker, the restarted worker no longer knows the page, and requests then reach the dev server's /api
// proxy, which answers 502 when no backend runs.
export async function startMocks() {
  // Workers registered by earlier versions would keep controlling the page.
  const registrations = (await navigator.serviceWorker?.getRegistrations()) ?? [];
  await Promise.all(registrations.map(r => r.unregister()));

  // ?flow=code-only|logs-only|no-servers|large|random before the # picks other fake Flow data.
  // ?inventory=large before the # loads 1,054 sample APIs for pagination checks (mocks/data.ts).
  const flow = new URLSearchParams(window.location.search).get('flow');
  if (isFlowDataset(flow)) chooseFlowDataset(flow);
  const version = new URLSearchParams(window.location.search).get('priority');
  if (version === 'v4' || version === 'v5') publishNewRun(version);

  const realFetch = window.fetch.bind(window);
  if (import.meta.env.VITE_SADE_MOCKS === 'policy') {
    // The real API answers first. The fake Policy endpoints answer only where the backend has no such route.
    window.fetch = async (input, init) => {
      const request = new Request(input, init);
      const real = await realFetch(request.clone());
      const path = new URL(request.url).pathname;
      if (real.status !== 404 && real.status !== 405) { markSample(path, false); return real; }
      const fake = await getResponse([...policyHandlers, ...overviewHandlers, ...scopeHandlers], request);
      if (fake) markSample(path, true);
      return fake ?? real;
    };
    console.info('[SADE] Real API, with fake Policy endpoints where the backend has none.');
    return;
  }
  window.fetch = async (input, init) => {
    const request = new Request(input, init);
    // Policy and Overview answers are marked as sample data here too, since nothing is real in this mode.
    const policy = await getResponse([...policyHandlers, ...overviewHandlers, ...scopeHandlers], request.clone());
    if (policy) { markSample(new URL(request.url).pathname, true); return policy; }
    const response = await getResponse(handlers, request);
    return response ?? realFetch(input, init);
  };
  // Console helpers to try the "new results" banner by hand.
  Object.assign(window, { sadeMock: { publishNewRun, markStale, chooseFlowDataset } });
  console.info('[SADE] Fake API on. Try sadeMock.publishNewRun() or sadeMock.markStale() in the console.');
}
