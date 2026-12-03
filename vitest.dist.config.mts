import { defineConfig } from 'vitest/config';

// The published build (tests-dist/): run after `npm run build`.
export default defineConfig({
  test: {
    globals: true,
    environment: 'node',
    include: ['tests-dist/**/*.spec.ts'],
    testTimeout: 20000,
  },
});
