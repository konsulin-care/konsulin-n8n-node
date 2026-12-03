import js from '@eslint/js';
import { n8nCommunityNodesPlugin } from '@n8n/eslint-plugin-community-nodes';
import { defineConfig, globalIgnores } from 'eslint/config';
import tseslint from 'typescript-eslint';

export default defineConfig(
  globalIgnores([
    'dist/',
    'coverage/',
    'node_modules/',
    // Generated pi workflow state: the test tool it rewrites and its config.
    // It is untyped by design, so it is not in tsconfig.json and cannot go
    // through the project service; Prettier and the line-limit check already
    // exempt it.
    '.pi/',
  ]),

  {
    files: ['**/*.{ts,mts,mjs}'],
    extends: [js.configs.recommended],
    rules: {
      'prefer-const': 'error',
      'no-console': 'error',
    },
  },

  // Every TypeScript file is type-checked through the project service, so
  // lint and `tsc` see the same program (tsconfig.json).
  {
    files: ['**/*.{ts,mts}'],
    extends: [tseslint.configs.strictTypeChecked, tseslint.configs.stylisticTypeChecked],
    languageOptions: {
      parserOptions: {
        projectService: true,
        tsconfigRootDir: import.meta.dirname,
      },
    },
    rules: {
      '@typescript-eslint/no-explicit-any': 'error',
      '@typescript-eslint/consistent-type-imports': [
        'error',
        { prefer: 'type-imports', fixStyle: 'separate-type-imports' },
      ],
      'prefer-const': 'error',
    },
  },

  // Shipped sources follow the n8n community rules in their strict, n8n Cloud
  // compatible form (no restricted globals or imports). lib/ is included
  // because it ships in dist/ and is scanned with the rest of the package.
  {
    files: ['lib/**/*.ts', 'nodes/**/*.ts', 'credentials/**/*.ts'],
    ignores: ['**/*.test.ts'],
    extends: [n8nCommunityNodesPlugin.configs.recommended],
  },
);
