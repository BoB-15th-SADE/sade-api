// Lists English UI strings in src/ that have no Korean translation, and fails if any.
// It finds t('...') calls and the label / hint / why / what / title / text strings handed to t() later.
// Usage: node scripts/check-ko.mjs
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';

const ko = JSON.parse(readFileSync('src/i18n/ko.json', 'utf8'));
const extra = JSON.parse(readFileSync('src/i18n/ko.extra.json', 'utf8'));
const keep = new Set([...ko.keep, ...extra.keep]);
const exact = new Map([...Object.entries(ko.exact), ...Object.entries(extra.exact)]);
const patterns = [...ko.patterns, ...extra.patterns].map(([re]) => new RegExp(re));
for (const en of Object.keys(ko.nouns)) {
  patterns.push(new RegExp(`^([\\d,]+) ${en.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?:s|es)?$`));
}

const EXTRACT = [
  /\bt\(\s*'([^']+)'/g,
  /\bt\(\s*"([^"]+)"/g,
  /\b(?:label|hint|title|text|why|what)\s*:\s*'([^']+)'/g,
  /\b(?:label|why|what|title|text)="([^"]+)"/g,
  /\bt\(\s*\w+\s*\?\s*'([^']+)'\s*:\s*'([^']+)'/g,
  /\?\s*'([A-Z][^']+)'\s*:\s*'([A-Z][^']+)'/g,
];
// Strings that are data or identifiers, never shown through t().
const IGNORE = /^(sade\.lang|ok|amber|red|tag|about:blank|[a-z_]+|\/.*)$/;

const files = [];
const walk = dir => {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) { if (!['mocks', 'test'].includes(name)) walk(p); }
    else if (/\.tsx?$/.test(name) && !/\.test\.tsx?$/.test(name)) files.push(p);
  }
};
walk('src');

const known = s => keep.has(s) || exact.has(s) || patterns.some(re => re.test(s)) || !/[A-Za-z]/.test(s);
const missing = new Map();
for (const file of files) {
  const src = readFileSync(file, 'utf8');
  for (const re of EXTRACT) {
    for (const m of src.matchAll(re)) {
      for (const s of m.slice(1).filter(Boolean)) {
        const text = s.replace(/\s+/g, ' ').trim();
        if (IGNORE.test(text) || known(text)) continue;
        missing.set(text, file);
      }
    }
  }
}
if (missing.size) {
  console.error(`${missing.size} strings have no Korean in src/i18n/ko.extra.json:`);
  for (const [s, f] of missing) console.error(`  ${JSON.stringify(s)}  (${f})`);
  process.exit(1);
}
console.log('Every UI string has a Korean translation.');
