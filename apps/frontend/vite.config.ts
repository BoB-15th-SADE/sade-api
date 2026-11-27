import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import { resolve } from 'node:path';

// SADE_UI_MOCKS turns the fake API on or off. Unset: on for the dev server, off for builds (the Docker image).
function mocksEnabled(command: 'serve' | 'build'): boolean {
  const flag = process.env.SADE_UI_MOCKS;
  if (flag === undefined || flag === '') return command === 'serve';
  return flag === 'true';
}

export default defineConfig(({ command }) => {
  const mocks = mocksEnabled(command);
  return {
    plugins: [react(), tailwindcss()],
    resolve: { alias: { '@': resolve(import.meta.dirname, 'src') } },
    define: { __SADE_MOCKS__: JSON.stringify(mocks) },
    server: {
      proxy: {
        // secure: false lets SADE_API_PROXY point at the compose stack (https://localhost, self-signed dev cert).
        '/api/': { target: process.env.SADE_API_PROXY ?? 'http://localhost:8000', changeOrigin: true, secure: false },
      },
    },
    build: { sourcemap: false },
    test: {
      environment: 'jsdom',
      // Intercept browser fetch calls directly; Node socket interception can bypass mocks after cancellation.
      alias: [{ find: /^@mswjs\/interceptors\/fetch$/, replacement: '@mswjs/interceptors/fetch/web' }],
      server: { deps: { inline: ['msw'] } },
      setupFiles: ['src/test/setup.ts'],
      css: false,
    },
  };
});
