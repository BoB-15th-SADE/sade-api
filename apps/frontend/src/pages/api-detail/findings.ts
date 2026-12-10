// What a reviewer should look at first in one API: collected review signals, then what could
// not be checked. Pure, so API details, the Inventory panel and the tests read the same list.
import type { ApiDetail, ApiField } from '../../api/types';
import { analysisState } from '../../api/analysis';
import { accessScopeLook, ANALYSIS_LOOK, AUTH, SENSITIVE_EMPTY, STATUS } from '../inventory/display';

export type FindingTone = 'danger' | 'caution' | 'unknown';
export interface Finding {
  key: string;
  tone: FindingTone;
  title: string;
  detail: string;
  // Filled into {name} slots as they are (labels, field names, counts).
  vars?: Record<string, string>;
}

// A field as a reviewer reads it: dotted path for nested body fields.
export const fieldName = (f: Pick<ApiField, 'name' | 'field_path'>) => (f.field_path.length ? f.field_path.join('.') : f.name);

const unique = (xs: string[]) => [...new Set(xs)];

// Declared authentication findings are hidden (11-11).
export const SHOW_DECLARED_AUTH = false;

export function apiFindings(api: ApiDetail): Finding[] {
  const out: Finding[] = [];
  const scope = api.access_scope ?? 'unknown';
  const isPublic = scope === 'public';
  const noAuth = SHOW_DECLARED_AUTH && api.access.auth_summary === 'none';

  if (api.state.value === 'shadow') {
    out.push({ key: 'shadow', tone: 'danger', title: 'Shadow', detail: 'Registered in the deployment and missing from its official spec.' });
  }
  if (isPublic && noAuth) {
    out.push({
      key: 'public_no_auth',
      tone: 'danger',
      title: 'Reachable from outside with no auth declared',
      detail: AUTH.none.hint!,
    });
  } else if (noAuth) {
    out.push({ key: 'no_auth', tone: 'danger', title: AUTH.none.text, detail: AUTH.none.hint! });
  }
  if (api.sensitive_labels.length) {
    const fields = api.fields.filter(f => f.sensitive.labels.length);
    out.push({
      key: 'sensitive',
      tone: 'danger',
      title: 'Sensitive labels recorded: {labels}',
      vars: { labels: api.sensitive_labels.join(', '), fields: unique(fields.map(fieldName)).join(', ') },
      detail: fields.length ? 'Fields with classification labels: {fields}' : 'Classification labels are recorded without field attribution. Runtime value transfer is not verified.',
    });
  }
  if (isPublic && !noAuth) {
    out.push({
      key: 'public',
      tone: 'caution',
      title: 'Public access classification',
      detail: accessScopeLook(scope).hint!,
    });
  }
  if (api.state.value === 'zombie') {
    out.push({ key: 'zombie', tone: 'caution', title: 'No call in the logs (Zombie)', detail: 'No calls during the verified collection window for this deployment.' });
  }
  if (api.gateway_bypass) {
    out.push({ key: 'bypass', tone: 'caution', title: 'Gateway bypass classification', detail: 'Stored gateway classification may reflect service-level inference. Direct request bypass is not verified.' });
  }
  if (SHOW_DECLARED_AUTH && api.access.auth_summary === 'mismatch') {
    out.push({ key: 'auth_mismatch', tone: 'caution', title: 'Code and spec disagree on auth (Mismatch)', detail: AUTH.mismatch.hint! });
  }
  if (api.status === 'not_in_spec') {
    out.push({ key: 'undocumented', tone: 'caution', title: 'Missing from the spec (Undocumented)', detail: STATUS.not_in_spec.hint! });
  }
  if (api.mismatch?.length) {
    out.push({
      key: 'field_mismatch',
      tone: 'caution',
      title: 'Fields differ between code and spec: {n}',
      detail: '{n} declaration differences. See Spec Match below. These do not confirm a vulnerability.',
      vars: { n: api.mismatch.length.toLocaleString('en-US') },
    });
  }

  // What could not be checked: a reviewer must not read these as safe.
  if (scope === 'unknown') {
    out.push({ key: 'scope_unknown', tone: 'unknown', title: 'Access scope is unconfirmed.', detail: accessScopeLook(scope).hint! });
  }
  if (SHOW_DECLARED_AUTH && api.access.auth_summary === 'unknown') {
    out.push({ key: 'auth_unknown', tone: 'unknown', title: 'Could not tell if auth is required', detail: AUTH.unknown.hint! });
  }
  // No labels read as "none found" only when the classification finished; a run known to be incomplete says so
  // (analysisState, as Inventory shows it). Historic rows without completeness metadata stay quiet.
  const state = analysisState(api);
  if (api.sensitive_state !== 'analyzed') {
    out.push({ key: 'sensitive_unknown', tone: 'unknown', title: 'Sensitive data not analyzed', detail: SENSITIVE_EMPTY[api.sensitive_state].hint! });
  } else if (!api.sensitive_labels.length && (['partial', 'failed', 'running', 'pending', 'not_analyzed'] as const).some(s => s === state)) {
    out.push(state === 'not_analyzed'
      ? { key: 'sensitive_unknown', tone: 'unknown', title: 'Sensitive data not analyzed', detail: SENSITIVE_EMPTY.not_analyzed.hint! }
      : { key: 'sensitive_unknown', tone: 'unknown', title: 'Sensitive data analysis not finished', detail: ANALYSIS_LOOK[state].hint ?? ANALYSIS_LOOK[state].text });
  }
  return out;
}
