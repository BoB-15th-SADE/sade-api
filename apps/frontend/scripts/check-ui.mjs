// Fails if shadcn's npm package "cn" is in package.json. This project keeps its own cn in
// src/lib/utils.ts; the shadcn CLI installs the package when it adds Tailwind v4 components.
// Usage: node scripts/check-ui.mjs
import { readFileSync } from 'node:fs';

const pkg = JSON.parse(readFileSync('package.json', 'utf8'));
if (pkg.dependencies?.cn || pkg.devDependencies?.cn) {
  console.error('package.json lists the npm package "cn". Remove it and import cn from @/lib/utils.');
  process.exit(1);
}
console.log('No "cn" package in package.json.');
