import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import * as lib from '../src/index.js';
// @ts-expect-error: a plain ES module shared with the conformance adapters, without type declarations.
import { sequenceVerifier } from '../conformance/implementations/sequences.mjs';

interface SequenceFile {
  profile: string;
  kind: string;
  vectors: { id: string; description: string; steps: { expect: { decision: string; code?: string; at?: number } }[] }[];
}

const file = JSON.parse(readFileSync(new URL('../test-vectors/plenipo-0.3-sequences.json', import.meta.url), 'utf8')) as SequenceFile;
const verifySequence = sequenceVerifier(lib) as (vector: unknown, file: unknown) => Promise<{ decision: string; code?: string; at?: number }[]>;

describe(`sequence vectors (${file.profile})`, () => {
  it('has sequences with both outcomes and unique ids', () => {
    expect(file.kind).toBe('sequences');
    const steps = file.vectors.flatMap((v) => v.steps);
    expect(steps.some((s) => s.expect.decision === 'ALLOW')).toBe(true);
    expect(steps.some((s) => s.expect.decision === 'DENY')).toBe(true);
    expect(new Set(file.vectors.map((v) => v.id)).size).toBe(file.vectors.length);
  });

  for (const v of file.vectors) {
    it(`${v.id}: ${v.description}`, async () => {
      const got = await verifySequence(v, file);
      expect(got).toHaveLength(v.steps.length);
      v.steps.forEach((s, i) => {
        expect(got[i].decision, `step ${i}`).toBe(s.expect.decision);
        if (s.expect.code) expect(got[i].code, `step ${i}`).toBe(s.expect.code);
        if (s.expect.at !== undefined) expect(got[i].at, `step ${i}`).toBe(s.expect.at);
      });
    });
  }
});
