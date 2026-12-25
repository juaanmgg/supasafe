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
  cpSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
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

/** Stops any network use of the program: a connection attempt ends it with an error. */
const guard = join(temp, 'no-network.mjs');
writeFileSync(
  guard,
  `import net from 'node:net';
import dns from 'node:dns';
import dgram from 'node:dgram';
import { syncBuiltinESMExports } from 'node:module';
const stop = () => { console.error('NETWORK USED'); process.exit(99); };
net.Socket.prototype.connect = stop;
dns.lookup = stop;
dns.promises.lookup = stop;
dgram.Socket.prototype.send = stop;
syncBuiltinESMExports();
`,
);
const noNetwork = ['--import', pathToFileURL(guard).href];
const node = (args) =>
  spawnSync(process.execPath, [...noNetwork, ...args], { cwd: app, encoding: 'utf8' });

const listFiles = (dir) =>
  readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter((e) => e.isFile())
    .map((e) => join(e.parentPath, e.name))
    .sort();
function hashOf(dir) {
  const hash = createHash('sha256');
  for (const f of listFiles(dir)) hash.update(f).update(readFileSync(f));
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

const extra = readdirSync(installed).filter(
  (f) => !['dist', 'README.md', 'LICENSE', 'SECURITY.md', 'package.json'].includes(f),
);
check('the package has only the expected files', extra.length === 0, extra.join(', '));
const answer = npm(['exec', '--no', '--', 'supasafe', '--version'], app).trim();
check(`the command answers ${version}`, answer === version, answer);

// The guard is only worth something if it stops the usual ways of connecting.
for (const [name, code] of [
  ['fetch', "fetch('http://127.0.0.1:65000')"],
  ['https', "import('node:https').then((m) => m.get('https://example.com'))"],
  ['net', "import('node:net').then((m) => m.connect(65000))"],
  ['dns', "import('node:dns').then((m) => m.lookup('example.com', () => {}))"],
]) {
  const probe = node(['-e', code]);
  check(`the network guard stops ${name}`, probe.status === 99, `exit ${probe.status}`);
}

const KEY_LIKE = /sk-[A-Za-z0-9_-]{20,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_.-]{20,}/g;
for (const [name, exit] of [
  ['vulnerable-vite-supabase', 1],
  ['clean-vite-supabase', 0],
]) {
  const project = join(temp, name);
  cpSync(join(REPO, 'test/fixtures', name), project, { recursive: true });
  const secrets = listFiles(project).flatMap((f) => readFileSync(f, 'utf8').match(KEY_LIKE) ?? []);
  const before = hashOf(project);
  for (const format of ['pretty', 'json', 'sarif']) {
    const res = node([cli, project, '--format', format]);
    writeFileSync(join(evidence, `${name}.${format}.txt`), res.stdout + res.stderr);
    const label = `${name}, ${format}`;
    check(`${label}: exit code ${exit}`, res.status === exit, `exit ${res.status} ${res.stderr}`);
    check(`${label}: no secret in full`, !secrets.some((s) => res.stdout.includes(s)));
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

for (const dir of readdirSync(temp)) {
  if (dir !== 'evidence') rmSync(join(temp, dir), { recursive: true, force: true });
}
console.log(`\n${failed ? `${failed} checks failed` : 'All checks passed'}. Reports: ${evidence}`);
process.exitCode = failed ? 1 : 0;
