import { defineConfig } from 'vitest/config';

const atLeast = (percent: number) => ({
  lines: percent,
  branches: percent,
  functions: percent,
  statements: percent,
});

/** Vitest config: tests sit next to their source as `*.test.ts`. */
export default defineConfig({
  test: {
    include: ['**/*.test.ts'],
    exclude: ['node_modules/**', 'dist/**', 'coverage/**'],
    coverage: {
      provider: 'v8',
      include: ['lib/**/*.ts', 'nodes/**/*.ts', 'credentials/**/*.ts'],
      exclude: ['**/*.test.ts'],
      reporter: ['text', 'json-summary'],
      thresholds: {
        'lib/**': atLeast(95),
        'nodes/**': atLeast(90),
        'credentials/**': atLeast(90),
      },
    },
  },
});
