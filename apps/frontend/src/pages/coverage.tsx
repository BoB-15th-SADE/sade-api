// Where each priority item's missing data is added: the page the Priority Evidence tab links to.
export type GapWhere = 'log' | 'spec' | 'code';

export const ITEM_WHERE: Record<string, GapWhere> = {
  S: 'log', E: 'log', public_access: 'log', U: 'log', O: 'log', T: 'log',
  H: 'spec', D: 'spec', M: 'code', anonymous_allowed: 'code', W: 'code', F: 'code',
};
export const WHERE_PAGE: Record<GapWhere, { to: string; label: string }> = {
  log: { to: '/logs', label: 'Log Sources' }, spec: { to: '/specs', label: 'Specifications' }, code: { to: '/code', label: 'Source Code' },
};
