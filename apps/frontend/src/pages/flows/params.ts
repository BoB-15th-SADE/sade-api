// Flows screen state kept in the address (#/flows?focus=...&data=card_number), so reload and Back show the
// same picture. Unknown values fall back to the defaults.
import { SOURCES, type ExploreDirection, type SourceName } from '../../api/types';

export const DIRECTIONS: readonly ExploreDirection[] = ['upstream', 'downstream', 'both'];
export const DEPTHS = [1, 2, 3, 4, 5] as const;
export const DEFAULT_DIRECTION: ExploreDirection = 'both';
export const DEFAULT_DEPTH = 1;

export interface FlowParams {
  // undefined = every layer.
  layers: SourceName[] | undefined;
  focus: string | null;
  api: string | null;
  direction: ExploreDirection;
  depth: number;
  trace: string | null;
  // The sensitive data type whose flow is lit (a label id such as card_number). It and a chosen request replace each other.
  data: string | null;
  sensitiveOpen: boolean;
  externalsExpanded: boolean;
  // The whole map shows services with no line one by one instead of as one box.
  isolatedExpanded: boolean;
  // API view only: the API's impact (up to three steps and its data stores) instead of its direct relations.
  impact: boolean;
  // 'api': the Flows by API tab, an API list beside the chosen API's flow. 'map': the service map.
  mode: 'map' | 'api';
}

const listOf = (v: string | null) => (v ?? '').split(',').filter(Boolean);

export function readFlowParams(p: URLSearchParams): FlowParams {
  const layers = listOf(p.get('layers')).filter((l): l is SourceName => (SOURCES as readonly string[]).includes(l));
  const direction = p.get('dir');
  const depth = Number(p.get('depth'));
  return {
    layers: layers.length && layers.length < SOURCES.length ? SOURCES.filter(s => layers.includes(s)) : undefined,
    focus: p.get('focus') || null,
    api: p.get('api'),
    direction: DIRECTIONS.includes(direction as ExploreDirection) ? (direction as ExploreDirection) : DEFAULT_DIRECTION,
    depth: (DEPTHS as readonly number[]).includes(depth) ? depth : DEFAULT_DEPTH,
    trace: p.get('trace') || null,
    data: p.get('data') || null,
    sensitiveOpen: p.get('sensitive') === '1' || !!p.get('data'),
    externalsExpanded: p.get('externals') === 'expanded',
    isolatedExpanded: p.get('isolated') === 'expanded',
    impact: p.get('impact') === '1',
    mode: p.get('mode') === 'api' ? 'api' : 'map',
  };
}

// null removes a key. Defaults are removed too, so the address stays short.
export type FlowChange = Partial<Record<'run_id' | 'api' | 'layers' | 'focus' | 'dir' | 'depth' | 'trace' | 'data' | 'sensitive' | 'externals' | 'isolated' | 'impact' | 'mode', string | null>>;

export function applyFlowChange(prev: URLSearchParams, change: FlowChange): URLSearchParams {
  const next = new URLSearchParams(prev);
  for (const [k, v] of Object.entries(change)) {
    if (v === null || v === undefined) next.delete(k);
    else next.set(k, v);
  }
  if (next.get('dir') === DEFAULT_DIRECTION) next.delete('dir');
  if (next.get('depth') === String(DEFAULT_DEPTH)) next.delete('depth');
  return next;
}

// Toggles one layer. The last layer on stays on (no layers would read as "all").
export function toggleLayer(current: readonly SourceName[] | undefined, layer: SourceName): string | null {
  const on = new Set(current ?? SOURCES);
  if (on.has(layer)) {
    if (on.size === 1) return current?.join(',') ?? null;
    on.delete(layer);
  } else on.add(layer);
  return on.size === SOURCES.length ? null : SOURCES.filter(s => on.has(s)).join(',');
}
