// The caller supplies the result of require.resolve(specifier) or import.meta.resolve(specifier)
// at the application's actual import site. CI reads bytes only.
import {createHash} from 'node:crypto';
import {readFileSync,realpathSync,existsSync,statSync} from 'node:fs';
import {dirname,join,relative,isAbsolute,sep} from 'node:path';
import {createRequire} from 'node:module';
import {fileURLToPath,pathToFileURL} from 'node:url';

export function packageReceipt({name,mode,resolved,files = []}) {
  if (!['import','require'].includes(mode) || files.length > 39) throw Error('Unsupported implementation selection');
  const entry=realpathSync(resolved.startsWith('file:') ? fileURLToPath(resolved) : resolved);
  let root=dirname(entry), manifest;
  for (;;) {
    if (existsSync(join(root,'package.json'))) {
      const pkg=JSON.parse(readFileSync(join(root,'package.json'),'utf8'));
      if (pkg.name === name) {manifest=pkg;break;}
      if (pkg.name) throw Error('Entry belongs to another package');
    }
    if (dirname(root)===root) throw Error('Package root unavailable');
    root=dirname(root);
  }
  const rel=relative(root,entry).split(sep).join('/');
  const sources=Object.create(null), hash=createHash('sha256');
  let total=0;
  for (const key of [...new Set([rel,...files])].sort()) {
    if (!/^[a-zA-Z0-9_./-]+\.(?:js|mjs|cjs)$/.test(key) || key.split('/').some(s=>['','.','..','node_modules'].includes(s))) throw Error('Expected package-relative JavaScript source');
    const file=realpathSync(join(root,key)), canonical=relative(root,file);
    if (isAbsolute(canonical) || canonical.split(sep).join('/')!==key || statSync(file).size>256000) throw Error('Unsupported implementation file');
    const bytes=readFileSync(file);total+=bytes.length;
    if (total>1000000) throw Error('Implementation exceeds 1 MB');
    const text=bytes.toString('utf8');
    if (!Buffer.from(text).equals(bytes)) throw Error('Implementation must be UTF-8');
    sources[key]=text;
    hash.update(key+'\0').update(createHash('sha256').update(bytes).digest());
  }
  return {package:{name,version:manifest.version,entry:rel,mode,sha256:hash.digest('hex')},files:sources};
}

export async function bindImplementation(options) {
  const receipt=packageReceipt(options);
  const file=options.resolved.startsWith('file:')?fileURLToPath(options.resolved):options.resolved;
  const url=pathToFileURL(realpathSync(file));
  const mod=options.mode==='require'?createRequire(url)(file):await import(url.href);
  const handlers=new Map();
  if (typeof mod==='function') handlers.set(mod,'default');
  for (const [key,descriptor] of Object.entries(Object.getOwnPropertyDescriptors(mod))) {
    if (/^[A-Za-z_$][\w$]*$/.test(key) && typeof descriptor.value==='function') handlers.set(descriptor.value,key);
  }
  return {receipt,handlers};
}
