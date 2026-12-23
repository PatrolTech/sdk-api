import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  // The examples import the package by its name; the tests run them against the sources.
  resolve: {
    alias: { '@patroltech/sdk-api': fileURLToPath(new URL('./src/index.ts', import.meta.url)) },
  },
  test: {
    environment: 'node',
    include: ['src/**/*.spec.ts', 'examples/**/*.spec.ts'],
  },
});
