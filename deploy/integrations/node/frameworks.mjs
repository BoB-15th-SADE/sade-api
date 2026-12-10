import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { routeMethods } from './registration.mjs';

function stack(router) {
  return router.stack ?? router._router?.stack ?? appStack(router);
}

function appStack(app) {
  try { return app.router?.stack ?? []; } catch { return []; } // Express 4 deprecates app.router.
}

function joinRoute(prefix, path) {
  if (!prefix || prefix === '/') return path;
  return path === '/' ? prefix : prefix.replace(/\/$/, '') + path;
}

// Install before mounting. watch() also works for external routers whose direct routes already exist.
export function captureExpress(app, capture) {
  const mounts = new WeakMap();
  const watched = new WeakSet();
  function watch(router) {
    if (watched.has(router)) return router;
    watched.add(router);
    const use = router.use;
    router.use = function (...args) {
      const first = args.flat(Infinity)[0];
      const hasPath = typeof first !== 'function';
      const paths = hasPath ? [args[0]].flat(Infinity) : ['/'];
      const handlers = (hasPath ? args.slice(1) : args).flat(Infinity);
      const result = use.apply(this, args);
      const added = stack(this).slice(-handlers.length);
      for (const [i, layer] of added.entries()) {
        const child = handlers[i];
        if (child && (Array.isArray(child.stack) || typeof child.set === 'function' && typeof child.use === 'function')) {
          mounts.set(layer, {paths, child});
        }
      }
      return result;
    };
    return router;
  }
  watch(app);
  function visit(router, prefix, parents) {
    if (parents.has(router)) { capture.incomplete(); return; }
    const chain = new Set(parents).add(router);
    for (const layer of stack(router)) {
      const route = layer.route;
      if (route) {
        let methods;
        if (route.methods._all) {
          capture.incomplete(); // Express accepts verbs beyond the receipt's method set.
          methods = routeMethods.map(method => method.toLowerCase());
        } else {
          methods = Object.keys(route.methods).filter(method => route.methods[method]);
          if (route.methods.get && !route.methods.head) methods.push('head');
        }
        for (const path of [route.path].flat()) {
          if (typeof path !== 'string' || /[{}]/.test(path)) { capture.incomplete(); continue; }
          for (const method of methods) {
            const dispatchMethod = method === 'head' && !route.methods.head ? 'get' : method;
            const chain = route.stack.filter(item => !item.method || item.method === dispatchMethod);
            const handler = chain.at(-1)?.handle;
            capture.add(method, joinRoute(prefix, path), handler);
          }
        }
      } else if (mounts.has(layer)) {
        const {paths, child} = mounts.get(layer);
        for (const path of paths) {
          if (typeof path === 'string' && !/[{}]/.test(path)) visit(child, joinRoute(prefix, path), chain);
          else capture.incomplete();
        }
      } else if (layer.handle?.stack || layer.name === 'mounted_app') {
        capture.incomplete();
      }
    }
  }
  return {watch, ready() { visit(app, '', new Set()); }};
}

// Call after creating the Nest application, before init/listen registers controllers.
export function captureNest(app, capture) {
  const adapter = app.getHttpAdapter();
  if (adapter.getType() === 'fastify') {
    capture.fastify(adapter.getInstance());
    return {ready() {}};
  }
  if (adapter.getType() === 'express') return captureExpress(adapter.getInstance(), capture);
  capture.incomplete();
  return {ready() {}};
}

function manifest(dist, name) {
  try { return Object.keys(JSON.parse(readFileSync(join(dist, 'server', name), 'utf8'))); }
  catch (err) { if (err.code === 'ENOENT') return []; throw err; }
}

// These are manifest paths. Retain the bracket syntax, including optional and required catch-all.
export function captureNextBuild(dist, capture, basePath) {
  if (basePath === undefined) {
    try { basePath = JSON.parse(readFileSync(join(dist, 'routes-manifest.json'), 'utf8')).basePath || ''; }
    catch (err) { if (err.code !== 'ENOENT') throw err; basePath = ''; }
  }
  const paths = manifest(dist, 'pages-manifest.json').filter(p => p === '/api' || p.startsWith('/api/'));
  for (const key of manifest(dist, 'app-paths-manifest.json')) {
    if (!key.endsWith('/route')) continue;
    const segments = key.split('/').slice(1, -1);
    if (segments.some(s => s.startsWith('@') || /^\(\.+\)/.test(s))) { capture.incomplete(); continue; }
    paths.push('/' + segments.filter(s => !/^\([^/]+\)$/.test(s)).join('/'));
  }
  for (const path of paths) capture.buildPaths.add(basePath + path);
  // A build manifest never establishes complete runtime method coverage.
  capture.incomplete();
}

// Wrap the selected App method or a Pages method branch. A request must enter that implementation.
export function observeNextHandler(capture, method, template, handler) {
  return function (request, ...args) {
    if (request.method === method && capture.buildPaths.has(template)) {
      let path = template.replace(/\[(?:\.\.\.)?([A-Za-z_][\w-]*)\]/g, '{$1}');
      const optional = template.match(/\/\[\[\.\.\.([A-Za-z_][\w-]*)\]\]$/);
      if (optional) {
        const prefix = template.slice(0, optional.index);
        const url = new URL(request.url, 'http://localhost');
        path = url.pathname.replace(/\/$/, '') === prefix ? prefix || '/' : path.replace('[{', '{').replace('}]', '}');
      }
      capture.add(method, path, handler);
    }
    return handler.call(this, request, ...args);
  };
}
