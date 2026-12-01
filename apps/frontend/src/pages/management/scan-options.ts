import type { components } from '../../api/schema.gen';

export type RoutingPreview = components['schemas']['RoutingPreviewView'];
export type ProfilesPreview = components['schemas']['ProfilePreviewView'];
export type Gateway = { name: string; kind: string; env: string; paths: string };
export type ScanOptions = {
  branch: string;
  gateways: Gateway[];
  profiles: Record<string, string[]>;
  routingCheck: RoutingPreview | null;
  profileCheck: ProfilesPreview | null;
};

export const gatewayKinds: Record<string, string> = {
  nginx: 'NGINX', caddy: 'Caddy', 'spring-cloud-gateway': 'Spring Cloud Gateway', zuul: 'Zuul', kong: 'Kong',
  'kubernetes-ingress': 'Kubernetes Ingress', 'kubernetes-httproute': 'Kubernetes HTTPRoute',
};
export const profileName = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$/;
export function gatewayPaths(gateway: Gateway) {
  return gateway.paths.split(/\r?\n/).map(path => path.trim()).filter(Boolean);
}
export function isRepoPath(path: string) {
  return !path.startsWith('/') && !path.includes('\\') && !/^(?:[A-Za-z]:|[a-z][a-z0-9+.-]*:\/\/)/i.test(path)
    && !path.split('/').includes('..');
}
export function validGateways(gateways: Gateway[]) {
  return gateways.every(gateway => {
    const files = gatewayPaths(gateway);
    return gateway.name.trim().length > 0 && files.length > 0 && files.every(isRepoPath);
  });
}
export function routingText(gateways: Gateway[]) {
  // JSON string quoting is valid YAML and preserves globs, whitespace and punctuation as literal values.
  return ['version: 1', 'gateways:', ...gateways.flatMap(g => [
    '  - name: ' + JSON.stringify(g.name.trim()), '    kind: ' + g.kind,
    ...(g.env.trim() ? ['    env: ' + JSON.stringify(g.env.trim())] : []),
    '    files:', ...gatewayPaths(g).map(path => '      - ' + JSON.stringify(path)),
  ])].join('\n');
}
export function scanBody(repo: string, branch: string, options?: ScanOptions): components['schemas']['ScanInput'] {
  if (!options || options.branch !== branch) return { repo, branch };
  const profiles = Object.keys(options.profiles).length > 0;
  const commit = options.routingCheck?.commit ?? (profiles ? options.profileCheck?.commit : undefined);
  return { repo, branch, ...(commit && { commit }), ...(options.gateways.length && { routing: routingText(options.gateways) }),
    ...(profiles && { profiles: options.profiles, profiles_framework: 'spring' as const }) };
}
