#!/usr/bin/env node
// Installs supasafe as a user would, in an empty temporary folder, and checks what it does there.
//
// Usage: npm run check-package [-- <version>]
//   without a version: packs the current dist/ (run "npm run build" first)
//   with a version:    installs that version from npm (after publishing it)
//
// The reports are kept as evidence in the folder printed at the end; the installation is deleted.

import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  chmodSync,
  cpSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const REPO = resolve(fileURLToPath(import.meta.url), '../..');
const published = process.argv[2];
const temp = mkdtempSync(join(tmpdir(), 'supasafe-check-'));
const app = join(temp, 'app');
const evidence = join(temp, 'evidence');
mkdirSync(app);
mkdirSync(evidence);

let failed = 0;
function check(name, ok, detail = '') {
  if (!ok) failed++;
  console.log(`${ok ? '✔' : '✘'} ${name}${ok || !detail ? '' : `: ${detail}`}`);
}

/** The npm that runs this script, without a shell: a path can have spaces, above all on Windows. */
const npmCli = process.env.npm_execpath;
if (!npmCli) throw new Error('Run it with "npm run check-package"');
const npm = (args, cwd) =>
  execFileSync(process.execPath, [npmCli, ...args], { cwd, encoding: 'utf8' });

/**
 * Ends the program with an error when it connects to anything or starts another program, which
 * could do it for it. Only "git ls-files" is allowed: it just reads the local index.
 */
const guard = join(temp, 'guard.mjs');
writeFileSync(
  guard,
  `import childProcess from 'node:child_process';
import dgram from 'node:dgram';
import dns from 'node:dns';
import { syncBuiltinESMExports } from 'node:module';
import net from 'node:net';
import { basename } from 'node:path';
const stop = (what) => () => {
  console.error('BLOCKED: ' + what);
  process.exit(99);
};
net.Socket.prototype.connect = stop('network');
dgram.Socket.prototype.send = stop('network');
for (const from of [dns, dns.promises, dns.Resolver.prototype, dns.promises.Resolver.prototype]) {
  for (const name of Object.getOwnPropertyNames(from)) {
    if (/^(?:lookup|resolve|reverse)/.test(name)) from[name] = stop('dns');
  }
}
const { spawn } = childProcess.ChildProcess.prototype;
childProcess.ChildProcess.prototype.spawn = function (options) {
  const git = /^git(?:\\.exe)?$/.test(basename(options.file)) && options.args.includes('ls-files');
  if (!git) stop('program ' + options.args.join(' '))();
  return spawn.call(this, options);
};
for (const name of ['spawnSync', 'execSync', 'execFileSync']) {
  childProcess[name] = stop('program, with ' + name);
}
syncBuiltinESMExports();
if (process.env.AS_TERMINAL) process.stdout.isTTY = process.stderr.isTTY = true;
`,
);

/** Where supasafe runs: empty folders that must stay empty, and no CI variable to behave for. */
const home = join(temp, 'home');
const cwd = join(temp, 'cwd');
const tmp = join(temp, 'tmp');
mkdirSync(home);
mkdirSync(cwd);
mkdirSync(tmp);
const env = {
  HOME: home,
  USERPROFILE: home,
  APPDATA: home,
  LOCALAPPDATA: home,
  TMPDIR: tmp,
  TEMP: tmp,
  TMP: tmp,
};
for (const name of ['PATH', 'Path', 'SystemRoot']) {
  if (process.env[name]) env[name] = process.env[name];
}
const node = (args, extra = {}, before = []) => {
  const command = [...before, process.execPath, '--import', pathToFileURL(guard).href, ...args];
  return spawnSync(command[0], command.slice(1), {
    cwd,
    env: { ...env, ...extra },
    encoding: 'utf8',
  });
};

const listFiles = (dir) =>
  readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter((e) => e.isFile())
    .map((e) => join(e.parentPath, e.name))
    .sort();
/** Changes when a file or a folder is added, removed or modified. */
function hashOf(dir) {
  const hash = createHash('sha256');
  hash.update(readdirSync(dir, { recursive: true }).sort().join('\n'));
  for (const f of listFiles(dir)) hash.update(readFileSync(f));
  return hash.digest('hex');
}

const own = JSON.parse(readFileSync(join(REPO, 'package.json'), 'utf8'));
let target = `supasafe@${published}`;
if (!published) {
  const [pack] = JSON.parse(
    npm(['pack', '--json', '--ignore-scripts', '--pack-destination', temp], REPO),
  );
  target = `../${pack.filename}`;
}
writeFileSync(join(app, 'package.json'), '{ "name": "app", "private": true }');
npm(['install', target, '--no-audit', '--no-fund'], app);

const installed = join(app, 'node_modules', 'supasafe');
const cli = join(installed, 'dist', 'cli.js');
const version = published ?? own.version;

const files = listFiles(installed).map((f) => relative(installed, f).replaceAll('\\', '/'));
const top = ['LICENSE', 'README.md', 'SECURITY.md', 'package.json'];
const extra = files.filter((f) => !top.includes(f) && !/^dist\/[\w/-]+\.js$/.test(f));
const absent = [...top, 'dist/cli.js'].filter((f) => !files.includes(f));
check('the package has only the expected files', extra.length === 0, extra.join(', '));
check('the package has every expected file', absent.length === 0, absent.join(', '));
const { packages } = JSON.parse(readFileSync(join(app, 'package-lock.json'), 'utf8'));
const scripts = Object.keys(packages).filter((name) => packages[name].hasInstallScript);
check('nothing runs when it is installed', scripts.length === 0, scripts.join(', '));
const answer = npm(['exec', '--no', '--', 'supasafe', '--version'], app).trim();
check(`the command answers ${version}`, answer === version, answer);
for (const option of ['--version', '--help']) {
  const res = node([cli, option], { AS_TERMINAL: '1' });
  check(`${option} in a terminal: exit code 0`, res.status === 0, `exit ${res.status}`);
}

// The guard is only worth something if it stops the usual ways of connecting.
for (const [name, code] of [
  ['fetch', "fetch('http://127.0.0.1:65000')"],
  ['https', "import('node:https').then((m) => m.get('https://example.com'))"],
  ['net', "import('node:net').then((m) => m.connect(65000))"],
  ['dns lookup', "import('node:dns').then((m) => m.lookup('example.com', () => {}))"],
  ['dns resolve', "new (require('node:dns').Resolver)().resolve4('example.com', () => {})"],
  ['another program', "import('node:child_process').then((m) => m.execFile('curl', ['-V']))"],
]) {
  const probe = node(['-e', code]);
  check(`the guard stops ${name}`, probe.status === 99, `exit ${probe.status}`);
}

// Something written there by a test would hide that supasafe writes it too.
const status = spawnSync('git', ['status', '--porcelain', '--ignored', 'test/fixtures'], {
  cwd: REPO,
  encoding: 'utf8',
});
const strange = status.status === 0 ? status.stdout : 'it needs git and a clone of the repository';
check('the example projects are as in git', strange === '', strange);

const KEY_LIKE = /sk-[A-Za-z0-9_-]{20,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_.-]{20,}/g;
for (const [name, exit] of [
  ['vulnerable-vite-supabase', 1],
  ['clean-vite-supabase', 0],
]) {
  const project = join(temp, name);
  cpSync(join(REPO, 'test/fixtures', name), project, { recursive: true });
  const secrets = listFiles(project).flatMap((f) => readFileSync(f, 'utf8').match(KEY_LIKE) ?? []);
  const before = hashOf(project);
  const colored = node([cli, project], { AS_TERMINAL: '1' });
  check(
    `${name}, in a terminal: exit code ${exit} and colors`,
    colored.status === exit && colored.stdout.includes('\x1b['),
    `exit ${colored.status} ${colored.stderr}`,
  );
  for (const format of ['pretty', 'json', 'sarif']) {
    const res = node([cli, project, '--format', format]);
    writeFileSync(join(evidence, `${name}.${format}.txt`), res.stdout + res.stderr);
    const label = `${name}, ${format}`;
    check(`${label}: exit code ${exit}`, res.status === exit, `exit ${res.status} ${res.stderr}`);
    check(
      `${label}: no secret in full`,
      !secrets.some((s) => (res.stdout + res.stderr).includes(s)),
    );
    const findings =
      format === 'json'
        ? JSON.parse(res.stdout).findings.length
        : format === 'sarif'
          ? JSON.parse(res.stdout).runs[0].results.length
          : (res.stdout.match(/Prompt to fix it/g) ?? []).length;
    check(`${label}: ${exit ? 'has' : 'no'} findings`, findings > 0 === (exit === 1), findings);
  }
  check(`${name}: the project is not modified`, hashOf(project) === before);
}

const missing = node([cli, join(temp, 'does-not-exist')]);
check('a folder that does not exist: exit code 2', missing.status === 2, `exit ${missing.status}`);

const empty = join(temp, 'empty');
mkdirSync(empty);
const nothing = node([cli, empty]);
check('an empty folder: exit code 2', nothing.status === 2, `exit ${nothing.status}`);

// A file and a folder that cannot be read. The administrator can read everything, so in a container
// that privilege is taken away first; Windows has no such permissions.
if (process.platform !== 'win32') {
  const locked = join(temp, 'locked');
  mkdirSync(join(locked, 'private'), { recursive: true });
  writeFileSync(join(locked, 'a.js'), '');
  writeFileSync(join(locked, '.env'), 'A=1');
  for (const name of ['.env', 'private']) chmodSync(join(locked, name), 0o000);
  const asUser =
    process.getuid() === 0 ? ['setpriv', '--bounding-set=-dac_override,-dac_read_search'] : [];
  for (const format of ['pretty', 'json', 'sarif']) {
    const res = node([cli, locked, '--format', format], {}, asUser);
    const text = res.stdout?.replace(/\s+/g, ' ') ?? '';
    check(
      `what cannot be read is named and the rest is checked, ${format}`,
      res.status === 0 && /No permission to read[^"]*: private\/, \.env/.test(text),
      `exit ${res.status} ${res.error ?? res.stderr}`,
    );
  }
  chmodSync(join(locked, 'private'), 0o700);
}

const written = [...readdirSync(home), ...readdirSync(cwd), ...readdirSync(tmp)];
check('supasafe leaves no files behind', written.length === 0, written.join(', '));

for (const dir of readdirSync(temp)) {
  if (dir !== 'evidence') rmSync(join(temp, dir), { recursive: true, force: true });
}
console.log(`\n${failed ? `${failed} checks failed` : 'All checks passed'}. Reports: ${evidence}`);
process.exitCode = failed ? 1 : 0;
