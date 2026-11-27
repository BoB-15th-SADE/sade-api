// Fake GET /settings/scope/defaults: the private ranges the backend treats as internal while the list is empty.
import { delay } from 'msw';
import { http, HttpResponse } from 'msw/http';

const DEFAULTS = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8', '::1/128', 'fc00::/7', 'fe80::/10'];

// The fake settings list internal ranges, so the defaults are not in use.
export const scopeHandlers = [
  http.get('/api/v1/settings/scope/defaults', async () => {
    await delay(100);
    return HttpResponse.json({ default_internal_networks: DEFAULTS, applied: false });
  }),
];
