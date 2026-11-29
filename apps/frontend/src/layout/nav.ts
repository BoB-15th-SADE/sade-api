import type { IconName } from '../components/Icon';

// Primary asset navigation. Optional legacy policy tools keep their direct routes.
export type NavLink = { id: string; label: string };
export type NavGroup = { label: string; subs: (NavLink | NavGroup)[] };
export type NavEntry = ({ kind: 'link'; icon: IconName } & NavLink) | ({ kind: 'group'; icon: IconName } & NavGroup) | { kind: 'divider' };

export const NAV: NavEntry[] = [
  { kind: 'link', id: 'overview', label: 'Overview', icon: 'home' },
  {
    kind: 'group',
    label: 'Connect',
    icon: 'plug',
    subs: [
      { id: 'specs', label: 'Specifications' },
      { id: 'code', label: 'Source Code' },
      { id: 'logs', label: 'Log Sources' },
    ],
  },
  { kind: 'divider' },
  { kind: 'group', label: 'APIs', icon: 'box', subs: [
    { id: 'inventory', label: 'Inventory' },
    { id: 'flows', label: 'Flows' },
  ] },
  { kind: 'group', label: 'Rules', icon: 'policy', subs: [
    { id: 'datatypes', label: 'Data Types' },
    { id: 'scoperules', label: 'Access Scope' },
  ] },
  { kind: 'group', label: 'SADE AI', icon: 'sade', subs: [
    { id: 'assessments', label: 'Assessment' },
    { id: 'red-testing', label: 'DAST testing' },
    { id: 'ai-configuration', label: 'Configuration' },
  ] },
];

export const isGroup = (x: NavLink | NavGroup): x is NavGroup => 'subs' in x;

// Every page id with its title, including Settings in the sidebar footer.
// csv, syslog and kafka are the steps behind Log Sources; they have no menu entry of their own.
export const PAGE_TITLES: Record<string, string> = { settings: 'Service names', 'ai-settings': 'Configuration', csv: 'Upload CSV', syslog: 'Syslog', kafka: 'Kafka',
  datatypes: 'Data Types', scoperules: 'Access Scope', policies: 'Policies', score: 'Score', findings: 'Score' };
const collect = (items: (NavLink | NavGroup)[]) =>
  items.forEach(x => (isGroup(x) ? collect(x.subs) : (PAGE_TITLES[x.id] = x.label)));
NAV.forEach(n => (n.kind === 'link' ? (PAGE_TITLES[n.id] = n.label) : n.kind === 'group' ? collect(n.subs) : null));

export const containsPage = (g: NavGroup, page: string): boolean =>
  g.subs.some(x => (isGroup(x) ? containsPage(x, page) : x.id === page));
