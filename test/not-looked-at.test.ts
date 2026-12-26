import { execFileSync } from 'node:child_process';
import { chmodSync, mkdirSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { EXIT_FINDINGS, EXIT_OK, EXIT_USAGE, FORMATS, run } from '../src/run.js';
import { MAX_FILE_SIZE } from '../src/walker.js';
import { realisticValue } from './helpers/realistic.js';
import { makeProject } from './helpers/tmp-project.js';

/** A 100/100 is only honest if the report says what was not looked at, in every format. */

const KEY = `sk-ant-api03-${realisticValue(95)}`;
const DB_URL = `postgres://admin:${realisticValue(16, 3)}@db.acme-prod.com/app`;
const PEM = `-----BEGIN PRIVATE KEY-----\n${realisticValue(64, 13)}\n-----END PRIVATE KEY-----\n`;

const restore: (() => void)[] = [];
afterEach(() => {
  vi.unstubAllEnvs();
  for (const f of restore.splice(0).reverse()) f();
});

function project(files: Record<string, string | Buffer>): string {
  const p = makeProject(files);
  restore.push(p.cleanup);
  return p.root;
}

function git(cwd: string, ...args: string[]) {
  execFileSync('git', args, {
    cwd,
    stdio: 'ignore',
    env: { ...process.env, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' },
  });
}

async function cli(root: string, format: string) {
  let out = '';
  let err = '';
  const code = await run([root, '--format', format], {
    stdout: (t) => (out += t),
    stderr: (t) => (err += t),
  });
  return { code, out, err, text: out.replace(/\s+/g, ' ') };
}

/** Every format warns about the file with these words, and the score and exit code stay clean. */
async function expectWarning(root: string, words: string, name: string) {
  for (const format of FORMATS) {
    const { code, out, text } = await cli(root, format);
    expect(code, format).toBe(EXIT_OK);
    if (format === 'pretty') {
      expect(text).toContain('100/100');
      expect(text).toContain(words);
      expect(text).toContain(name);
      continue;
    }
    const json = JSON.parse(out);
    const messages: string[] =
      format === 'json'
        ? [...json.notices, ...json.coverage].map((n) => n.message)
        : json.runs[0].invocations[0].toolExecutionNotifications.map(
            (n: { message: { text: string } }) => n.message.text,
          );
    expect(messages, format).toHaveLength(1);
    expect(messages[0], format).toContain(words);
    expect(messages[0], format).toContain(name);
  }
}

async function expectFinding(root: string, ruleId: string, file: string) {
  for (const format of FORMATS) {
    const { code, out } = await cli(root, format);
    expect(code, format).toBe(EXIT_FINDINGS);
    expect(out, format).toContain(ruleId);
    expect(out, format).toContain(file);
  }
}

describe('files that were skipped', () => {
  it('names a file larger than 1 MB, but not an image or a lockfile', async () => {
    const root = project({
      'src/a.ts': 'x',
      'dist/bundle.js': 'a'.repeat(MAX_FILE_SIZE + 1),
      'package-lock.json': 'a'.repeat(MAX_FILE_SIZE + 1),
      'logo.png': 'x',
      '.yarn/releases/yarn-4.cjs': 'a'.repeat(MAX_FILE_SIZE + 1),
      '.DS_Store': Buffer.from([0, 0, 0, 1]),
    });
    await expectWarning(root, 'Larger than 1 MB', 'dist/bundle.js');
    const json = JSON.parse((await cli(root, 'json')).out);
    expect(json.skippedFiles).toBe(5);
    expect(json.skipped).toContainEqual({ path: 'logo.png', reason: 'binary' });
    expect(json.notices[0].files).toEqual(['dist/bundle.js']);
  });

  it('names a file that should be text and is not', async () => {
    const root = project({ 'src/a.ts': 'x', '.env': Buffer.from([65, 61, 0, 0, 0, 66, 1]) });
    await expectWarning(root, 'content is not text', '.env');
  });

  it('cuts a long list in the message, never in the JSON', async () => {
    const big = 'a'.repeat(MAX_FILE_SIZE + 1);
    const files = Array.from({ length: 8 }, (_, i) => [`src/big${i}.js`, big]);
    const root = project({ 'src/a.ts': 'x', ...Object.fromEntries(files) });
    await expectWarning(root, 'Larger than 1 MB', 'and 3 more');
    expect(JSON.parse((await cli(root, 'json')).out).notices[0].files).toHaveLength(8);
  });

  // Windows only lets the administrator create them.
  it.skipIf(process.platform === 'win32')(
    'names a link to something outside the folder, not one inside it',
    async () => {
      const outside = project({ 'shared.env': 'A=1' });
      const root = project({ 'src/a.ts': 'x' });
      symlinkSync(join(outside, 'shared.env'), join(root, '.env'));
      symlinkSync(join(root, 'src/a.ts'), join(root, 'src/b.ts'));
      symlinkSync(outside, join(root, 'node_modules'));
      await expectWarning(root, 'outside this folder', '.env');
      expect(JSON.parse((await cli(root, 'json')).out).skippedFiles).toBe(1);
    },
  );

  // The administrator can read everything. scripts/check-package.mjs also covers that case.
  it.skipIf(process.platform === 'win32' || process.getuid?.() === 0)(
    'names what it has no permission to read, and checks the rest',
    async () => {
      const root = project({ 'src/a.ts': 'x', '.env': 'A=1', 'private/b.ts': 'x' });
      const locked = [join(root, '.env'), join(root, 'private')];
      for (const path of locked) chmodSync(path, 0o000);
      restore.push(() => locked.forEach((path) => chmodSync(path, 0o700)));
      await expectWarning(root, 'No permission to read', 'private/, .env');
    },
  );
});

it.skipIf(process.platform === 'win32')('names a folder with a line break', async () => {
  const root = project({ 'src/a.ts': 'x', 'odd\nname/b.ts': 'x' });
  const json = JSON.parse((await cli(root, 'json')).out);
  expect(json.notices[0].files).toEqual(['odd\uFFFDname/']);
});

describe('UTF-16 files, as Windows PowerShell saves them', () => {
  const text = `ANTHROPIC_API_KEY=${KEY}\r\n`;
  const le = Buffer.from(text, 'utf16le');
  const be = Buffer.from(le).swap16();
  it.each([
    ['little endian', Buffer.concat([Buffer.from([0xff, 0xfe]), le])],
    ['big endian', Buffer.concat([Buffer.from([0xfe, 0xff]), be])],
    ['little endian without a mark', le],
    ['big endian without a mark', be],
  ])('reads them: %s', async (_name, content) => {
    await expectFinding(project({ 'config.env.ts': content }), 'SECRET-001', 'config.env.ts:1');
  });

  it('reads both parts when ordinary text was added at the end', async () => {
    const start = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from('A=1\r\n', 'utf16le')]);
    for (const [first, second] of [
      [start, Buffer.from(text)],
      [Buffer.concat([Buffer.from([0xff, 0xfe]), le]), Buffer.from('OTHER_VARIABLE=123456789\n')],
    ]) {
      const root = project({ '.env': Buffer.concat([first!, second!]) });
      const json = JSON.parse((await cli(root, 'json')).out);
      expect(json.findings.map((f: { ruleId: string }) => f.ruleId)).toEqual(['SECRET-001']);
    }
  });

  it('takes the mark of UTF-8 out of the first line', async () => {
    const root = project({ 'a.ts': `\uFEFFconst key = '${KEY}';` });
    const json = JSON.parse((await cli(root, 'json')).out);
    expect(json.findings[0].column).toBe(14);
  });
});

describe('nothing to check', () => {
  it.each(FORMATS)('is an error with exit code 2, not a 100/100: %s', async (format) => {
    const { code, out, err } = await cli(project({}), format);
    expect(code).toBe(EXIT_USAGE);
    expect(out).toBe('');
    expect(err).toContain('nothing to check');
  });

  it('is not an error when a .env in .gitignore had something to report', async () => {
    const root = project({ '.env': `VITE_DATABASE_URL=${DB_URL}` });
    writeFileSync(join(root, '.gitignore'), '*');
    expect((await cli(root, 'json')).code).toBe(EXIT_FINDINGS);
  });

  it('says why when every file was skipped', async () => {
    const { code, err } = await cli(project({ 'a.js': 'a'.repeat(MAX_FILE_SIZE + 1) }), 'json');
    expect(code).toBe(EXIT_USAGE);
    expect(err).toContain('Larger than 1 MB, so nothing in them was checked: a.js');
  });
});

describe('git', () => {
  it('checks every file that git tracks, even if .gitignore excludes it now', async () => {
    const root = project({ '.gitignore': 'config/\n', 'config/keys.ts': `const k = '${KEY}';` });
    git(root, 'init', '-q');
    git(root, 'add', '-f', 'config/keys.ts');
    await expectFinding(root, 'SECRET-001', 'config/keys.ts:1');
  });

  it.each([
    ['is not installed', () => vi.stubEnv('PATH', '')],
    ['fails', (root: string) => writeFileSync(join(root, '.git/index'), 'broken')],
  ])('warns when the folder is a repository and git %s', async (_name, breakGit) => {
    const root = project({ '.gitignore': '.env\n', '.env': `KEY=${KEY}`, 'src/a.ts': 'x' });
    git(root, 'init', '-q');
    git(root, 'add', '-f', '.env');
    breakGit(root);
    await expectWarning(join(root), 'git is not installed or did not answer', '.env');
    const sub = project({ 'web/a.ts': 'x' });
    mkdirSync(join(sub, '.git'));
    await expectWarning(join(sub, 'web'), 'git is not installed or did not answer', 'committed');
  });

  it('asks the repository that each file belongs to', async () => {
    const root = project({
      'src/a.ts': 'x',
      'backend/db.js': `connect("${DB_URL}")`,
      'backend/.gitignore': 'node_modules\n',
      'backend/new.js': `connect("${DB_URL}")`,
    });
    git(root, 'init', '-q');
    git(join(root, 'backend'), 'init', '-q');
    git(join(root, 'backend'), 'add', 'db.js');
    const json = JSON.parse((await cli(root, 'json')).out);
    expect(json.findings.map((f: { file: string }) => f.file)).toEqual(['backend/db.js']);
    expect(json.coverage.map((c: { details: object }) => c.details)).toEqual([
      { files: 'backend/new.js' },
    ]);
  });

  it('believes this repository first, when a folder has become another one', async () => {
    const root = project({ 'web/db.js': `connect("${DB_URL}")` });
    git(root, 'init', '-q');
    git(root, 'add', '.');
    git(join(root, 'web'), 'init', '-q');
    await expectFinding(root, 'SECRET-003', 'web/db.js:1');
  });

  it('leaves out a copy of another project in an ignored folder', async () => {
    const root = project({
      '.gitignore': 'reference/\n',
      'reference/other/db.js': `connect("${DB_URL}")`,
    });
    git(root, 'init', '-q');
    git(join(root, 'reference/other'), 'init', '-q');
    git(join(root, 'reference/other'), 'add', '.');
    const json = JSON.parse((await cli(root, 'json')).out);
    expect([json.filesScanned, json.findings]).toEqual([1, []]);
  });

  it('is not misled by the variables of a git hook', async () => {
    const root = project({ 'web/db.js': `connect("${DB_URL}")` });
    git(root, 'init', '-q');
    git(root, 'add', '.');
    vi.stubEnv('GIT_DIR', join(root, '.git'));
    expect((await cli(join(root, 'web'), 'json')).code).toBe(EXIT_FINDINGS);
  });

  it('says nothing about git when the folder is not a repository', async () => {
    const json = JSON.parse((await cli(project({ 'src/a.ts': 'x' }), 'json')).out);
    expect(json.notices).toEqual([]);
  });

  it.each([
    ['a database password', 'server/db.ts', `connect('${DB_URL}')`, 'A database URL'],
    ['a database password in .env', '.env', `DATABASE_URL=${DB_URL}`, 'A database URL'],
    ['a private key', 'server.pem', PEM, 'A private key'],
  ])('warns about %s in a file that git does not have yet', async (_name, file, content, words) => {
    const root = project({ [file]: content, 'src/a.ts': 'x' });
    git(root, 'init', '-q');
    await expectWarning(root, words, file);
    expect((await cli(root, 'pretty')).out).toContain('Not in git yet');

    git(root, 'add', file);
    expect((await cli(root, 'json')).code).toBe(EXIT_FINDINGS);
  });

  it('does not warn about local databases, examples or files in .gitignore', async () => {
    const root = project({
      '.gitignore': '.env\n',
      '.env': `DATABASE_URL=${DB_URL}`,
      'server/db.ts': "connect('postgres://postgres:s3cretLocal@localhost:5432/app')",
      'localhost-key.pem': PEM,
    });
    git(root, 'init', '-q');
    const json = JSON.parse((await cli(root, 'json')).out);
    expect([...json.notices, ...json.coverage]).toEqual([]);
  });
});
