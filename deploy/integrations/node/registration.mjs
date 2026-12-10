// Install on the application root before registering any routes. Export to a private file after readiness.
import {writeFileSync, renameSync} from 'node:fs';
import {randomUUID} from 'node:crypto';

export const routeMethods = Object.freeze(['GET','POST','PUT','PATCH','DELETE','HEAD','OPTIONS','TRACE']);

export function captureRoutes({repo, commit, service, buildId, environment, deploymentVersion, implementation}) {
  const identity = [repo, commit, service, buildId, environment, deploymentVersion];
  if (identity.some(value => typeof value !== 'string' || !value)) throw Error('Missing deployment identity');
  const routes = new Map(), registrations = new Map();
  let partial = false;
  const buildPaths = new Set();
  function add(method, rawPath, handler) {
    if (typeof rawPath !== 'string' || typeof method !== 'string') { partial = true; return; }
    const path = rawPath.replace(/:([a-zA-Z_][\w]*)\b/g, '{$1}'), verb = method.toUpperCase();
    const segment = /^(?:[A-Za-z0-9._~-]|\{[A-Za-z_][A-Za-z0-9_.-]*\})+$/;
    if (!routeMethods.includes(verb) ||
        !path.startsWith('/') || path.length > 512 || path !== '/' &&
        path.slice(1).replace(/\/$/, '').split('/').some(s => !segment.test(s) || s === '..' || s === '.') ||
        routes.size >= 5000) { partial = true; return; }
    const key = verb + ' ' + path;
    const binding = implementation?.handlers.get(handler);
    if (routes.has(key) && registrations.get(key)?.symbol !== binding) registrations.delete(key);
    else if (!routes.has(key) && binding) registrations.set(key,{method:verb,path,symbol:binding});
    routes.set(key,{method:verb,path});
  }
  function fastify(app) {
    if (app.printRoutes().trim() !== '(empty tree)') partial = true;
    app.addHook('onRoute', options => {
      if (/[{}]|::/.test(options.url) || options.constraints && Object.keys(options.constraints).length) {
        partial = true;
        return;
      }
      for (const method of [].concat(options.method)) add(method, options.url, options.handler);
    });
  }
  function save(file, {complete = false} = {}) {
    const data = {identity, observed_at:new Date().toISOString(), state:complete && !partial ? 'complete':'partial',
      routes:[...routes.values()]};
    if (registrations.size) Object.assign(data,{package:implementation.receipt.package,registrations:[...registrations.values()]});
    if (buildPaths.size) data.build_paths = [...buildPaths];
    const tmp = file + '.' + randomUUID();
    writeFileSync(tmp,JSON.stringify(data),{mode:0o600,flag:'wx'}); renameSync(tmp,file);
  }
  return {fastify, add, save, buildPaths, incomplete(){partial=true;}};
}
