// Makes src/api/schema.gen.ts from the backend's OpenAPI snapshot (apps/backend/openapi.json, api.md v1.6.3).
// Usage: node scripts/api-types.mjs          write the file
//        node scripts/api-types.mjs --check  fail if the file is not what the snapshot makes now
import { readFileSync, writeFileSync } from 'node:fs';
import openapiTS from 'openapi-typescript';

const SNAPSHOT = new URL('../../backend/openapi.json', import.meta.url);
const OUT = new URL('../src/api/schema.gen.ts', import.meta.url);

const made = await openapiTS(SNAPSHOT);
// Git may check the file out with CRLF; compare the text, not the line endings.
const lf = s => s.replace(/\r\n/g, '\n');

if (process.argv.includes('--check')) {
  let current = '';
  try {
    current = readFileSync(OUT, 'utf8');
  } catch {
    // missing reads as different
  }
  if (lf(current) !== lf(made)) {
    console.error('src/api/schema.gen.ts is not what apps/backend/openapi.json makes. Run: npm run api-types');
    process.exit(1);
  }
  console.log('src/api/schema.gen.ts matches apps/backend/openapi.json.');
} else {
  writeFileSync(OUT, made);
  console.log('Wrote src/api/schema.gen.ts from apps/backend/openapi.json.');
}
