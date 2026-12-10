import { describe, expect, it } from 'vitest';
import { EXIT_OK, EXIT_USAGE, parseArgs, run, type Io } from '../src/run.js';
import { TOOL_NAME, VERSION } from '../src/meta.js';

function captureIo() {
  const out: string[] = [];
  const err: string[] = [];
  const io: Io = { stdout: (t) => out.push(t), stderr: (t) => err.push(t) };
  return { io, out: () => out.join(''), err: () => err.join('') };
}

describe('parseArgs', () => {
  it('defaults to the current folder and pretty output', () => {
    expect(parseArgs([], captureIo().io)).toEqual({ path: '.', format: 'pretty' });
  });

  it('reads path and --json', () => {
    expect(parseArgs(['./app', '--json'], captureIo().io)).toEqual({
      path: './app',
      format: 'json',
    });
  });

  it.each(['pretty', 'json', 'sarif'])('reads --format %s', (format) => {
    expect(parseArgs(['--format', format], captureIo().io).format).toBe(format);
  });

  it('accepts --json together with --format json, but not with another format', () => {
    expect(parseArgs(['--json', '--format', 'json'], captureIo().io).format).toBe('json');
    expect(() => parseArgs(['--json', '--format', 'sarif'], captureIo().io)).toThrow();
  });

  it('rejects unsupported formats', () => {
    expect(() => parseArgs(['--format', 'xml'], captureIo().io)).toThrow();
  });

  it('has no --lang option: the report is English only', () => {
    expect(() => parseArgs(['--lang', 'es'], captureIo().io)).toThrow();
  });
});

describe('run', () => {
  it('returns a usage error for a missing folder', async () => {
    const c = captureIo();
    expect(await run(['./does-not-exist-123'], c.io)).toBe(EXIT_USAGE);
    expect(c.err()).toContain('is not a folder');
  });

  it('returns a usage error for an unknown flag', async () => {
    expect(await run(['--nope'], captureIo().io)).toBe(EXIT_USAGE);
  });

  it('prints the version from package.json', async () => {
    const c = captureIo();
    expect(await run(['--version'], c.io)).toBe(EXIT_OK);
    expect(c.out().trim()).toBe(VERSION);
  });

  it('uses the centralized tool name in --help', async () => {
    const c = captureIo();
    expect(await run(['--help'], c.io)).toBe(EXIT_OK);
    expect(c.out()).toContain(`Usage: ${TOOL_NAME}`);
  });
});
