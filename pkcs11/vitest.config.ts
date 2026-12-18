import { defineConfig } from 'vitest/config';

// Named *.e2e.ts, as in aws-kms/, so that the library's `npm test` at the repository root, which picks up
// every *.test.ts, does not run them without pkcs11js installed: this package has its own `npm test`.
export default defineConfig({
  test: {
    include: ['test/**/*.e2e.ts'],
  },
});
