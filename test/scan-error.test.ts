import { expect, it, vi } from 'vitest';
import { EXIT_USAGE, run } from '../src/run.js';

vi.mock('../src/scanner.js', () => ({
  scan: () => Promise.reject(new Error('could not read a file')),
}));

it('does not end as if all were well when the scan fails', async () => {
  let err = '';
  const code = await run(['.'], { stdout: () => {}, stderr: (t) => (err += t) });
  expect(code).toBe(EXIT_USAGE);
  expect(err).toContain('could not read a file');
});
