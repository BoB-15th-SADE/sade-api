// How a Flow line looks. Every line is grey; only a line sending to an outside target has a colour.
// Its width is one of three steps by call count. The count itself shows only on the line under the
// mouse or the chosen line. Pure, so the legend and the tests read the same rules the canvas uses.
import type { CodeResolution, FlowEdgeKind, FlowNode } from '../api/types';

export const LINE_GREY = '#8a939a';
// Okabe-Ito reddish purple: apart from the Public orange and the attack-path red, also for
// colour-blind readers.
export const EXTERNAL_COLOR = '#CC79A7';

// Calls on a line -> width step. Lines with no calls seen (code only) take the first step.
export const CALL_STEPS = [
  { below: 100, width: 1.25, label: 'Under 100 calls' },
  { below: 1000, width: 2, label: '100 to 999 calls' },
  { below: Infinity, width: 3, label: '1,000 calls or more' },
] as const;

export const callStep = (count: number) => CALL_STEPS.findIndex(s => count < s.below);
export const lineWidth = (count: number) => CALL_STEPS[callStep(count)]!.width;

export interface EdgeLook {
  color: string;
  width: number;
  // Call count text, only for lines seen in logs. Shown on hover and when chosen.
  label: string | null;
}

export function edgeLook(line: { observed: boolean; count: number; external: boolean }): EdgeLook {
  return {
    color: line.external ? EXTERNAL_COLOR : LINE_GREY,
    width: lineWidth(line.count),
    label: line.observed ? line.count.toLocaleString('en-US') : null,
  };
}

// Call counts stay hidden by default: they show on the line under the mouse and the chosen line,
// attack paths included.
export const countShown = (id: string, at: { hovered: string | null; selected: string | null }) => id === at.hovered || id === at.selected;

// What a line's data does, for the line panel's heading (text only, no colour).
export const LINE_FLOWS = ['inbound', 'internal', 'store', 'outbound'] as const;
export type LineFlow = (typeof LINE_FLOWS)[number];

export const FLOW_VIEW: Record<LineFlow, { label: string; hint: string }> = {
  inbound: { label: 'Inbound', hint: 'Requests coming in: from Clients, or a gateway route.' },
  internal: { label: 'Internal Call', hint: 'One service calling another.' },
  store: { label: 'Storage', hint: 'Data going into a database.' },
  outbound: { label: 'To Outside Target', hint: 'Data leaving for an outside target.' },
};

// Read from contract fields only: from Clients or a route -> inbound; into a database -> store;
// into an outside target -> outbound; anything else between services -> internal.
export function lineFlow(
  line: { source: string; target: string; kinds: readonly FlowEdgeKind[] },
  typeOf: (id: string) => FlowNode['type'] | undefined,
): LineFlow {
  if (typeOf(line.source) === 'clients' || line.kinds.includes('route')) return 'inbound';
  if (typeOf(line.target) === 'database') return 'store';
  if (typeOf(line.target) === 'external') return 'outbound';
  return 'internal';
}

// What the code says about a line, for the line panel. null = not found in code.
export const CODE_VIEW: Record<'resolved' | 'candidate', { label: string; hint: string }> = {
  resolved: { label: 'Code: Resolved', hint: 'The code calls this target directly.' },
  candidate: { label: 'Code: Candidate', hint: 'The code probably calls this target; the scanner was not certain.' },
};
export const codeView = (code: CodeResolution) => (code === null ? null : CODE_VIEW[code]);
