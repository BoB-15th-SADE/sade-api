import type { ApiDetail } from '../../api/types';

export function redResultsHref(api: Pick<ApiDetail, 'method' | 'path_template' | 'service'>) {
  return '/red-testing?' + new URLSearchParams({
    tab: 'results', service: api.service, method: api.method, path: api.path_template,
  });
}
