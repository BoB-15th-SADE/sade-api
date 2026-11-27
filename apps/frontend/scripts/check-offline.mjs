// Fails when the build output references an absolute http(s) address.
// The dashboard ships into customer networks with no internet access, so every asset must be local.
// Usage: node scripts/check-offline.mjs <dist dir>
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, extname } from 'node:path';

// Addresses that appear as text and are never requested. Anything else fails the check.
const ALLOWED = [
  /^http:\/\/www\.w3\.org\//, // SVG / XML namespace identifiers
  // ELK (Flow layout, in its Web Worker): EMF and ELK model namespace names, compared as text
  /^http:\/\/(www\.eclipse\.org\/(emf\/2002\/Ecore|emf\/2003\/XMLType|elk\/ElkGraph)|\/org\/eclipse\/emf\/ecore\/util\/ExtendedMetaData)$/,
  /^https:\/\/react\.dev\/errors\/$/, // React 19 production error message text
  /^https:\/\/reactrouter\.com\//, // React Router warning text
  /^https:\/\/github\.com\/ungap\/url-search-params/, // React Router warning text
  /^https:\/\/github\.com(?:\/OWNER(?:\/REPO)?)?$/, // GitHub connection value and organization / repository input placeholders, sent to SADE API
  /^https:\/\/(?:company\.ghe\.com|github\.company\.com)$/, // Enterprise address placeholders, never requested by the browser
  /^http:\/\/localhost$/, // React Router base for parsing relative paths with new URL(); not fetched
  /^https:\/\/host(\/api\/v3)?\.?$/, // placeholder inside a Korean dictionary sentence (GitHub Enterprise address format)
  /^https:\/\/tailwindcss\.com$/, // Tailwind's license comment at the top of the CSS
  /^https:\/\/reactflow\.dev\/$/, // React Flow: library name in its dev warning text
  /^https:\/\/\$\{e\}flow\.dev\/error#\d+$/, // React Flow: error help text
  /^https:\/\/reactflow\.dev\?utm_source=attribution$/, // React Flow attribution link, hidden with proOptions.hideAttribution
  /^https:\/\/rolldown\.rs\/in-depth\//, // bundler runtime: error message text
];
const TEXT = new Set(['.html', '.js', '.mjs', '.css', '.json', '.svg', '.webmanifest', '.txt']);

const root = process.argv[2] ?? 'dist';
const hits = [];
const walk = dir => {
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) { walk(path); continue; }
    if (!TEXT.has(extname(name))) continue;
    for (const [url] of readFileSync(path, 'utf8').matchAll(/https?:\/\/[^\s"'`)<>\\]+/g)) {
      if (!ALLOWED.some(re => re.test(url))) hits.push(`${path}: ${url}`);
    }
  }
};
walk(root);
if (hits.length) {
  console.error(`External addresses found in ${root}:\n${hits.join('\n')}`);
  process.exit(1);
}
console.log(`No external addresses in ${root}.`);
