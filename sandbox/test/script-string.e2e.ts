import { describe, expect, it } from 'vitest';
import { scriptString } from '../src/http.js';

// Values written into an inline <script> (CodeQL js/bad-code-sanitization): the literal must not be able
// to close the element, open an HTML comment or break the line, whatever the value holds.
describe('scriptString', () => {
  it('cannot close the script element or open a comment', () => {
    const out = scriptString('</script><script>alert(1)</script><!--&');
    expect(out).not.toMatch(/[<>&]/);
    expect(out).toContain('\\u003c/script\\u003e');
    expect(JSON.parse(out)).toBe('</script><script>alert(1)</script><!--&');
  });

  it('escapes the line separators that end a statement in older engines', () => {
    const out = scriptString('a\u2028b\u2029c');
    expect(out).toBe('"a\\u2028b\\u2029c"');
    expect(JSON.parse(out)).toBe('a\u2028b\u2029c');
  });

  it('leaves an ordinary request path as JSON would write it', () => {
    expect(scriptString('/requests/3f2a9c1e-7b4d-4e8a-9f00-1c2d3e4f5a6b')).toBe('"/requests/3f2a9c1e-7b4d-4e8a-9f00-1c2d3e4f5a6b"');
  });

  it('evaluates to the same string inside a script', () => {
    const value = '/requests/x"y\\z</script>';
    // eslint-disable-next-line no-new-func
    expect(new Function(`return ${scriptString(value)}`)()).toBe(value);
  });
});
