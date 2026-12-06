import { defineConfig } from 'vitest/config';

// Named *.e2e.ts so that the library's `npm test` at the repository root, which picks up every *.test.ts,
// does not run them: the service has its own `npm test`.
export default defineConfig({
  test: {
    include: ['test/**/*.e2e.ts'],
    testTimeout: 60_000,
  },
});
