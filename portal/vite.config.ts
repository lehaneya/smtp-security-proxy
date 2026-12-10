/// <reference types="vitest/config" />
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { fileURLToPath } from 'node:url';

// Where `npm run dev` / `vite preview` send /api and /admin (same origin, like lean).
const apiProxy = process.env.PORTAL_API_PROXY ?? 'http://localhost:8080';

const monacoEsm = fileURLToPath(new URL('./node_modules/monaco-editor/esm/vs/', import.meta.url));

// One build for every environment: nothing environment-specific is baked in. The app reads
// /config.json at startup (see src/config.ts).
export default defineConfig({
  plugins: [react()],
  resolve: {
    // monaco-editor 0.5x's export map rewrites "monaco-editor/esm/vs/…", the path monaco-yaml's
    // worker (monaco-worker-manager) still imports; point it at the files directly.
    alias: [{ find: /^monaco-editor\/esm\/vs\/(.*)$/, replacement: `${monacoEsm}$1` }],
  },
  build: {
    target: 'es2022',
    sourcemap: false,
    chunkSizeWarningLimit: 4096, // Monaco; loaded only on the raw policy tab
  },
  worker: { format: 'es' },
  server: {
    port: 5173,
    // `npm run dev` against a local management-api (same origin, like lean).
    proxy: { '/api': apiProxy, '/admin': apiProxy },
  },
  // `vite preview` as well: the kind browser tests serve dist/ this way.
  preview: {
    proxy: { '/api': apiProxy, '/admin': apiProxy },
  },
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: ['src/test/setup.ts'],
    include: ['src/**/*.test.{ts,tsx}'],
    css: false,
    // Room for the 5s asyncUtilTimeout set in src/test/setup.ts.
    testTimeout: 15000,
  },
});
