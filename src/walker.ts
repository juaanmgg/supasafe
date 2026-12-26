import { execFile } from 'node:child_process';
import { existsSync, readdir, type Dirent } from 'node:fs';
import { readFile, realpath, stat } from 'node:fs/promises';
import { dirname, isAbsolute, join, posix, relative, sep } from 'node:path';
import { promisify } from 'node:util';
import fg from 'fast-glob';
import ignore, { type Ignore } from 'ignore';
import type { SourceFile } from './types.js';

/** Always skipped, even without a .gitignore. */
const ALWAYS_IGNORED = ['**/node_modules/**', '**/.git/**'];

/** .env, .env.local, .env.production... (whatever .gitignore says, they are read separately). */
const ENV_FILE = /^\.env(?:\.[\w.-]+)?$/;

export const MAX_FILE_SIZE = 1024 * 1024; // 1 MB

const BINARY_EXTENSIONS = new Set([
  'heic', 'heif', 'icns', 'glb', 'png', 'jpg', 'jpeg', 'gif', 'webp', 'avif', 'ico', 'bmp', 'tiff', 'psd',
  'mp3', 'mp4', 'mov', 'avi', 'webm', 'wav', 'ogg', 'flac',
  'woff', 'woff2', 'ttf', 'otf', 'eot',
  'zip', 'gz', 'tgz', 'bz2', 'xz', '7z', 'rar', 'tar',
  'pdf', 'exe', 'dll', 'so', 'dylib', 'bin', 'wasm', 'class', 'jar',
  'sqlite', 'db', 'lockb',
]); // prettier-ignore

/** Files that rules would read: when one of them turns out to be binary, something is odd. */
const TEXT_EXTENSION =
  /\.(?:[cm]?[jt]sx?|json[c5]?|ya?ml|toml|sql|html?|vue|svelte|astro|mdx?|txt|py|rb|php|go|rs|java|kt|swift|dart|cs|sh|ps1|ini|conf|cfg|properties|tfvars|pem|key)$/i;

/** Often larger than 1 MB, and written by a tool: lockfiles, Yarn itself, drawings. */
const GENERATED =
  /(?:^|[-./])lock(?:\.\w+)?$|(?:^|\/)(?:npm-shrinkwrap\.json|\.pnp\.c?js|\.yarn\/.*)$|\.svg$/;

/**
 * - binary: images, fonts, compiled files...
 * - too-large: more than 1 MB
 * - unreadable: a file or a folder that the system does not let us read
 * - link: a symbolic link to something outside the scanned folder
 */
export type SkipReason = 'binary' | 'too-large' | 'unreadable' | 'link';

export interface SkippedPath {
  path: string;
  reason: SkipReason;
}

/** Whether a skipped path could have had something to report, unlike an image or a lockfile. */
export function isWorthNaming({ path, reason }: SkippedPath): boolean {
  const name = posix.basename(path);
  if (reason === 'binary') return ENV_FILE.test(name) || TEXT_EXTENSION.test(name);
  return !(reason === 'too-large' && GENERATED.test(path));
}

export interface WalkResult {
  files: SourceFile[];
  /** .env files excluded by .gitignore: local secrets, read only for public-prefixed values. */
  ignoredEnvFiles: SourceFile[];
  skipped: SkippedPath[];
  /** The folder is in a git repository, but git is missing or did not answer. */
  gitFailed: boolean;
}

interface GitignoreScope {
  dir: string; // relative dir ("" for root), posix
  ig: Ignore;
}

function isIgnored(path: string, scopes: GitignoreScope[]): boolean {
  for (const { dir, ig } of scopes) {
    if (dir === '' || path.startsWith(`${dir}/`)) {
      const rel = dir === '' ? path : path.slice(dir.length + 1);
      // Empty for the folder that the .gitignore is in.
      if (rel !== '' && ig.ignores(rel)) return true;
    }
  }
  return false;
}

function looksBinary(buf: Buffer): boolean {
  const end = Math.min(buf.length, 8000);
  for (let i = 0; i < end; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

/**
 * Encoding of a text saved as UTF-16, as Windows PowerShell does with "echo ... > .env". Without
 * the mark at the start, it is recognized by its Latin letters: every other byte is zero.
 */
function utf16(buf: Buffer): 'utf-16le' | 'utf-16be' | undefined {
  if (buf[0] === 0xff && buf[1] === 0xfe) return 'utf-16le';
  if (buf[0] === 0xfe && buf[1] === 0xff) return 'utf-16be';
  const pairs = Math.floor(Math.min(buf.length, 8000) / 2);
  if (pairs < 4 || buf.length % 2 !== 0) return undefined;
  const zeros = [0, 0];
  for (let i = 0; i < pairs * 2; i++) if (buf[i] === 0) zeros[i % 2]!++;
  if (zeros[0] === 0 && zeros[1]! >= pairs * 0.9) return 'utf-16le';
  if (zeros[1] === 0 && zeros[0]! >= pairs * 0.9) return 'utf-16be';
  return undefined;
}

/** The text of a file, without its byte order mark; undefined when it is not text. */
function decode(buf: Buffer): string | undefined {
  const encoding = utf16(buf);
  if (!encoding && looksBinary(buf)) return undefined;
  // UTF-16 with ordinary text added at the end (echo ... >> .env, from another terminal).
  if (encoding && /[\t\r\n -~]{24}/.test(buf.toString('latin1'))) {
    return buf
      .toString('latin1')
      .replace(/^(?:ÿþ|þÿ)/, '')
      .replaceAll('\0', '');
  }
  const text = new TextDecoder(encoding ?? 'utf-8').decode(buf);
  return encoding && text.includes('\0') ? undefined : text;
}

/** Whether `root` is inside a git repository, without asking git. */
function hasGitFolder(root: string): boolean {
  for (let dir = root; ; dir = dirname(dir)) {
    if (existsSync(join(dir, '.git'))) return true;
    if (dir === dirname(dir)) return false;
  }
}

const execFileAsync = promisify(execFile);

/**
 * Paths that git tracks under `root`, relative to it (`git ls-files`). Undefined when `root` is not
 * inside a git repository or git is not installed. It only reads the local index: no network.
 */
export async function gitTrackedFiles(root: string): Promise<Set<string> | undefined> {
  // Inside a git hook these name a repository, which may not be the one of this folder.
  const env = { ...process.env };
  for (const name of ['DIR', 'WORK_TREE', 'INDEX_FILE', 'COMMON_DIR', 'PREFIX']) {
    delete env[`GIT_${name}`];
  }
  try {
    const { stdout } = await execFileAsync(
      'git',
      // fsmonitor off: never start a helper program configured in the repository.
      ['-c', 'core.fsmonitor=false', 'ls-files', '-z', '--cached'],
      { cwd: root, env, maxBuffer: 256 * 1024 * 1024, timeout: 30_000, windowsHide: true },
    );
    return new Set(stdout.split('\0').filter(Boolean));
  } catch {
    return undefined;
  }
}

/** Whether a symbolic link goes to a file or folder that the scan does not reach by itself. */
async function goesOutside(root: string, path: string): Promise<boolean> {
  try {
    const rel = relative(await realpath(root), await realpath(join(root, path)));
    return rel === '..' || rel.startsWith(`..${sep}`) || isAbsolute(rel);
  } catch {
    return false; // it goes nowhere
  }
}

/**
 * Lists the project's files, honouring every .gitignore in the tree (except for the files that git
 * tracks anyway) and skipping node_modules, .git, binary files and files larger than 1 MB. Inside a
 * git repository, each file says whether git tracks it. What cannot be read is skipped, not fatal.
 */
export async function walk(root: string): Promise<WalkResult> {
  const unreadableDirs: string[] = [];
  const links: string[] = [];
  /** Folders with a repository of their own, such as submodules. */
  const nestedRepos: string[] = [];
  const toPosix = (abs: string) => relative(root, abs).split(sep).join('/');

  /** Lists a folder for fast-glob, writing down what it would leave out or fail at. */
  const listDir = (
    dir: string,
    options: { withFileTypes: true },
    done: (err: NodeJS.ErrnoException | null, found: Dirent[]) => void,
  ) =>
    readdir(dir, options, (err, found) => {
      if (err) {
        if (err.code !== 'ENOENT') unreadableDirs.push(toPosix(dir));
        return done(null, []);
      }
      for (const e of found) {
        const path = toPosix(join(dir, e.name));
        if (e.isSymbolicLink() && e.name !== 'node_modules') links.push(path);
        // fast-glob never enters a folder whose name has a line break.
        if (e.isDirectory() && /[\n\r\u2028\u2029]/.test(e.name)) unreadableDirs.push(path);
        if (e.name === '.git' && toPosix(dir) !== '') nestedRepos.push(toPosix(dir));
      }
      done(null, found);
    });

  const entries = await fg('**/*', {
    cwd: root,
    dot: true,
    onlyFiles: true,
    followSymbolicLinks: false,
    ignore: ALWAYS_IGNORED,
    fs: { readdir: listDir as typeof readdir },
  });
  entries.sort();

  const scopes: GitignoreScope[] = [];
  for (const entry of entries) {
    if (posix.basename(entry) !== '.gitignore') continue;
    const dir = posix.dirname(entry);
    // When it cannot be read, nothing is ignored; the file itself is reported below.
    const rules = await readFile(join(root, entry), 'utf8').catch(() => '');
    scopes.push({ dir: dir === '.' ? '' : dir, ig: ignore().add(rules) });
  }

  const tracked = await gitTrackedFiles(root);
  // A copy of another project in an ignored folder is not part of this one.
  const repos = nestedRepos.filter((dir) => !isIgnored(`${dir}/`, scopes));
  const nested = new Map<string, Set<string> | undefined>();
  for (let i = 0; i < repos.length; i += 8) {
    await Promise.all(
      repos.slice(i, i + 8).map(async (dir) => {
        nested.set(dir, await gitTrackedFiles(join(root, dir)));
      }),
    );
  }
  /** Whether this repository, or the closest one that the file is inside of, has it. */
  const isTracked = (path: string): boolean | undefined => {
    if (tracked?.has(path)) return true;
    if (nested.size > 0) {
      for (let dir = posix.dirname(path); dir !== '.'; dir = posix.dirname(dir)) {
        if (nested.has(dir)) return nested.get(dir)?.has(path.slice(dir.length + 1));
      }
    }
    return tracked ? false : undefined;
  };

  const result: WalkResult = {
    files: [],
    ignoredEnvFiles: [],
    skipped: [],
    gitFailed:
      (!tracked && hasGitFolder(root)) || [...nested.values()].some((files) => files === undefined),
  };
  // Whatever .gitignore says, a file committed before (or with "git add -f") is in the repository.
  const isLeftOut = (path: string) => isIgnored(path, scopes) && !isTracked(path);

  for (const dir of unreadableDirs) {
    const hasTracked = [...(tracked ?? [])].some((path) => path.startsWith(`${dir}/`));
    if (dir === '' || hasTracked || !isIgnored(`${dir}/`, scopes)) {
      result.skipped.push({ path: dir === '' ? '.' : `${dir}/`, reason: 'unreadable' });
    }
  }
  for (const path of links) {
    if (isLeftOut(path) && !ENV_FILE.test(posix.basename(path))) continue;
    if (await goesOutside(root, path)) result.skipped.push({ path, reason: 'link' });
  }
  for (const path of entries) {
    const isEnv = ENV_FILE.test(posix.basename(path));
    const ignored = isLeftOut(path);
    if (ignored && !isEnv) continue;

    const ext = posix.extname(path).slice(1).toLowerCase();
    if (BINARY_EXTENSIONS.has(ext)) {
      result.skipped.push({ path, reason: 'binary' });
      continue;
    }
    const abs = join(root, path);
    let content: string | undefined;
    try {
      if ((await stat(abs)).size > MAX_FILE_SIZE) {
        result.skipped.push({ path, reason: 'too-large' });
        continue;
      }
      content = decode(await readFile(abs));
    } catch {
      result.skipped.push({ path, reason: 'unreadable' });
      continue;
    }
    if (content === undefined) {
      result.skipped.push({ path, reason: 'binary' });
      continue;
    }
    const file: SourceFile = { path, content, lines: content.split(/\r?\n/) };
    const inGit = isTracked(path);
    if (inGit !== undefined) file.tracked = inGit;
    if (ignored) result.ignoredEnvFiles.push(file);
    else result.files.push(file);
  }
  return result;
}
