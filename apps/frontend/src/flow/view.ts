// Turns a Flow graph into what the canvas draws: Clients, gateways, services, databases and outside
// targets, one drawn node per Flow node and one drawn edge per Flow edge. Every mark comes from
// contract fields. Servers are not drawn; a service's servers show in its panel and as the
// same-server outline when it is chosen.
import type { CodeResolution, FlowEdge, FlowEdgeKind, FlowNode, FlowUnresolved, UnresolvedDatabaseEvidence } from '../api/types';
import { gatewayServices, roleOf, topologyColumns, type NodeRole } from './grouping';

export type UnresolvedByKind = Partial<Record<FlowEdgeKind, number>>;

export interface ViewNode {
  id: string;
  node: FlowNode;
  role: NodeRole;
  // A service or gateway with sensitive APIs.
  sensitive: boolean;
  // Public: the node's own `exposed` (result_flow.json), never worked out from the lines drawn.
  exposed: boolean;
  unresolved: UnresolvedByKind;
  column: number;
  component: string;
  // Local presentation metadata. Members and their evidence remain original objects.
  externalGroup?: { members: FlowNode[]; internalEdges: FlowEdge[] };
  // Services with no line at all, folded into one box on the whole map. Members are the original view nodes.
  isolatedGroup?: { members: ViewNode[] };
  // The box every flow without a known caller starts from (callers.ts). Entries are the original view nodes.
  unknownCallers?: { entries: ViewNode[] };
  unresolvedDatabase?: { source: string; count: number; evidence: UnresolvedDatabaseEvidence[] };
}

export interface ViewEdge {
  id: string;
  source: string;
  target: string;
  // The Flow edges this line stands for. One part = a plain edge.
  parts: FlowEdge[];
  merged: boolean;
  kinds: FlowEdgeKind[];
  code: CodeResolution;
  observed: boolean;
  count: number;
  externalGroup?: boolean;
  callsUnknown?: boolean;
  unresolvedDatabase?: true;
  // From the Unknown callers box: no caller was found.
  unknownCaller?: true;
}

export interface FlowView {
  nodes: ViewNode[];
  edges: ViewEdge[];
}

const CODE_RANK = { resolved: 2, candidate: 1 } as const;
const codeRank = (c: CodeResolution) => (c === null ? 0 : CODE_RANK[c]);
export const logicalReceiverOnly = (parts: readonly FlowEdge[]): boolean =>
  parts.length > 0 && parts.every(p => p.stage === 'logical_receiver');

// The surest code value wins: resolved > candidate > null (logs only).
export function strongestCode(codes: readonly CodeResolution[]): CodeResolution {
  return codes.reduce<CodeResolution>((best, c) => (codeRank(c) > codeRank(best) ? c : best), null);
}

// Several Flow edges read as one (a drawn line between two nodes, for the line panel).
export function mergeEdges(id: string, source: string, target: string, parts: FlowEdge[]): ViewEdge {
  const physical = parts.filter(p => p.stage !== 'logical_receiver');
  return {
    id,
    source,
    target,
    parts,
    merged: true,
    kinds: [...new Set(parts.map(p => p.kind))],
    code: strongestCode(parts.map(p => p.code)),
    observed: physical.some(p => p.observed),
    count: physical.reduce((sum, p) => sum + p.count, 0),
  };
}

const plainEdge = (e: FlowEdge): ViewEdge => ({ ...mergeEdges(e.id, e.source, e.target, [e]), merged: false });

export function unresolvedByNode(unresolved: readonly FlowUnresolved[]): Map<string, UnresolvedByKind> {
  const out = new Map<string, UnresolvedByKind>();
  for (const u of unresolved) {
    const byKind = out.get(u.from) ?? {};
    byKind[u.kind] = (byKind[u.kind] ?? 0) + u.count;
    out.set(u.from, byKind);
  }
  return out;
}

export const unresolvedTotal = (u: UnresolvedByKind | undefined) =>
  Object.values(u ?? {}).reduce((sum, n) => sum + n, 0);

interface GraphInput {
  nodes: readonly FlowNode[];
  edges: readonly FlowEdge[];
  unresolved: readonly FlowUnresolved[];
}

export function buildView(graph: GraphInput): FlowView {
  const gateways = gatewayServices(graph.edges);
  const unresolved = unresolvedByNode(graph.unresolved);
  const ids = new Set(graph.nodes.map(n => n.id));
  const databases = new Map<string, NonNullable<ViewNode['unresolvedDatabase']>>();
  const services = new Set(graph.nodes.filter(node => node.type === 'service').map(node => node.id));
  for (const row of graph.unresolved) {
    if (row.kind !== 'database' || !row.evidence?.length || !services.has(row.from)) continue;
    const previous = databases.get(row.from);
    if (previous) previous.evidence.push(...row.evidence);
    else databases.set(row.from, { source: row.from, count: unresolved.get(row.from)?.database ?? row.count, evidence: [...row.evidence] });
  }
  // These are presentation-only nodes. The server's graph and observation totals stay authoritative.
  const databaseEdges: ViewEdge[] = [];
  const databaseNodes = [...databases.values()].map(unresolvedDatabase => {
    let id = 'unresolved-db:' + unresolvedDatabase.source;
    while (ids.has(id)) id += ':';
    ids.add(id);
    databaseEdges.push({
      id, source: unresolvedDatabase.source, target: id, parts: [], merged: false,
      kinds: ['database'], code: 'candidate', observed: false, count: 0, unresolvedDatabase: true,
    });
    const node: FlowNode = {
      id, type: 'database', label: 'Unresolved database', sources: { code: true, spec: false, log: false },
      hosts: [], ips: [], system: null, sensitive: false, exposed: false, bypass: false,
    };
    return { node, unresolvedDatabase };
  });
  const columns = topologyColumns([...ids], [...graph.edges, ...databaseEdges]);
  const nodes: ViewNode[] = graph.nodes.map(node => {
    const role = roleOf(node, gateways);
    return {
      id: node.id,
      node,
      role,
      // DB and outside-target sensitivity comes in a later step.
      sensitive: node.type === 'service' && node.sensitive,
      exposed: node.exposed,
      unresolved: unresolved.get(node.id) ?? {},
      ...columns.get(node.id)!,
    };
  });
  // One drawn edge per Flow edge (one per kind, as in the contract); an edge to itself is not drawn.
  const edges = graph.edges.filter(e => ids.has(e.source) && ids.has(e.target) && e.source !== e.target).map(plainEdge);
  return {
    nodes: [...nodes, ...databaseNodes.map(({ node, unresolvedDatabase }): ViewNode => ({
      id: node.id, node, unresolvedDatabase, role: 'database', sensitive: false, exposed: false, unresolved: {},
      ...columns.get(node.id)!,
    }))],
    edges: [...edges, ...databaseEdges],
  };
}
