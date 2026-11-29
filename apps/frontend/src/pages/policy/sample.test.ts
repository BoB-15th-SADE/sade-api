// Production builds must never answer with fake data or show the "Sample data" badge.
// Build-time switches can't be flipped inside vitest, so this checks the source wiring that keeps them out.
import { describe, expect, it } from 'vitest';

const files = import.meta.glob<string>(['/src/**/*.{ts,tsx}', '/vite.config.ts', '!/src/**/*.test.{ts,tsx}'], { query: '?raw', import: 'default', eager: true });

describe('fake API stays out of production builds', () => {
  it('loads the fake API only behind __SADE_MOCKS__', () => {
    const main = files['/src/main.tsx']!;
    expect(main).toMatch(/if \(__SADE_MOCKS__\) \{\s*const \{ startMocks \} = await import\('\.\/mocks\/browser'\);/);
    // Nothing outside the mocks folder (and the test setup) imports the fake API.
    const importers = Object.entries(files)
      .filter(([path, src]) => !path.startsWith('/src/mocks/') && !path.startsWith('/src/test/') && /from '[./]*mocks\//.test(src))
      .map(([path]) => path);
    expect(importers).toEqual([]);
  });

  it('turns the fake API off for builds unless SADE_UI_MOCKS=true', () => {
    const config = files['/vite.config.ts']!;
    expect(config).toContain("if (flag === undefined || flag === '') return command === 'serve';");
    expect(config).toContain("return flag === 'true';");
  });

  it('records sample paths only from the fake API and renders the badge only in mock builds', () => {
    const callers = Object.entries(files).filter(([, src]) => /markSample\(/.test(src)).map(([path]) => path).sort();
    expect(callers).toEqual(['/src/mocks/browser.ts', '/src/pages/policy/sample.tsx']);
    expect(files['/src/pages/policy/sample.tsx']).toContain('return __SADE_MOCKS__ ? <DevSampleBadge {...props} /> : null;');
  });
});
