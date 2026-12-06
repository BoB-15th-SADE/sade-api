// What each Flow node is on screen: its role, dependency depth, and which services
// share a server. Read only from contract fields (type, hosts, route edges with code), never from names.
import type { FlowEdge, FlowNode } from '../api/types';

export type NodeRole = 'public_clients' | 'partner_clients' | 'internal_clients' | 'unknown_clients' | 'legacy_clients' | 'unknown_callers' | 'host' | 'gateway' | 'service' | 'database' | 'external';

export const clientScope = (node: FlowNode) => node.type === 'clients' ? node.client_origin?.scope ?? 'legacy' : null;
export const externalOrigin = (node: FlowNode) => clientScope(node) === 'public' || clientScope(node) === 'partner';

// Only stored typed attribution determines a client-family name, never its id/label or today's settings.
export function nodeLabel(node: FlowNode, translate: (text: string) => string = text => text): string {
  switch (clientScope(node)) {
    case 'public': return translate('Public Clients');
    case 'partner': return node.client_origin?.partner_name || translate('Partner Clients');
    case 'internal': return translate('Internal Clients');
    case 'unknown': return translate('Unknown Clients');
    case 'legacy': return translate('Unsplit Clients');
    // The code names the database kind but not its address: the name keeps saying so.
    default: return node.address_unresolved ? `${node.label} (${translate('address unknown')})` : node.label;
  }
}

// Collapse original directed cycles, then rank the condensation DAG by longest predecessor path.
// Id ordering only breaks layout ties; neither roles nor names determine depth.
export function topologyColumns(ids: readonly string[], edges: readonly Pick<FlowEdge, 'source' | 'target'>[]): Map<string, { component: string; column: number }> {
  const next = new Map([...ids].sort().map(id => [id, new Set<string>()]));
  for (const e of edges) if (next.has(e.source) && next.has(e.target)) next.get(e.source)!.add(e.target);
  const index = new Map<string, number>(), low = new Map<string, number>();
  const stack: string[] = [], active = new Set<string>(), component = new Map<string, string>();
  let sequence = 0;
  const visit = (id: string) => {
    index.set(id, sequence); low.set(id, sequence++);
    stack.push(id); active.add(id);
    for (const target of [...next.get(id)!].sort()) {
      if (!index.has(target)) { visit(target); low.set(id, Math.min(low.get(id)!, low.get(target)!)); }
      else if (active.has(target)) low.set(id, Math.min(low.get(id)!, index.get(target)!));
    }
    if (low.get(id) !== index.get(id)) return;
    const members: string[] = [];
    let member: string;
    do { member = stack.pop()!; active.delete(member); members.push(member); } while (member !== id);
    const key = members.sort()[0]!;
    for (const n of members) component.set(n, key);
  };
  for (const id of next.keys()) if (!index.has(id)) visit(id);

  const dag = new Map([...new Set(component.values())].sort().map(id => [id, new Set<string>()]));
  const incoming = new Map([...dag.keys()].map(id => [id, 0]));
  for (const [source, targets] of next) for (const target of targets) {
    const a = component.get(source)!, b = component.get(target)!;
    if (a !== b && !dag.get(a)!.has(b)) { dag.get(a)!.add(b); incoming.set(b, incoming.get(b)! + 1); }
  }
  const depth = new Map([...dag.keys()].map(id => [id, 0]));
  const ready = [...dag.keys()].filter(id => incoming.get(id) === 0);
  for (let i = 0; i < ready.length; i++) for (const target of dag.get(ready[i]!)!) {
    depth.set(target, Math.max(depth.get(target)!, depth.get(ready[i]!)! + 1));
    incoming.set(target, incoming.get(target)! - 1);
    if (incoming.get(target) === 0) ready.push(target);
  }
  return new Map([...next.keys()].map(id => [id, { component: component.get(id)!, column: depth.get(component.get(id)!)! }]));
}

// A gateway sends a route edge found in code.
export function gatewayServices(edges: readonly FlowEdge[]): Set<string> {
  return new Set(edges.filter(e => e.kind === 'route' && e.code !== null).map(e => e.source));
}

export function roleOf(node: FlowNode, gateways: ReadonlySet<string>): NodeRole {
  if (node.type === 'service') return gateways.has(node.id) ? 'gateway' : 'service';
  if (node.type === 'clients') {
    const scope = clientScope(node)!;
    return `${scope}_clients`;
  }
  return node.type;
}

// Services that share a server with this one (any of its servers), itself excluded.
export function sameServer(node: FlowNode, all: readonly FlowNode[]): Set<string> {
  const hosts = new Set(node.hosts);
  return new Set(all.filter(n => n.id !== node.id && n.type === 'service' && n.hosts.some(h => hosts.has(h))).map(n => n.id));
}
