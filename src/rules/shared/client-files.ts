import type { SourceFile } from '../../types.js';

const CODE_EXTENSIONS = /\.(?:[cm]?[jt]sx?|vue|svelte|astro)$/;

/** Paths that run on a server, at build time or only in tests, never in the browser. */
const NON_CLIENT_PATHS = [
  /(?:^|\/)supabase\/functions\//,
  /(?:^|\/)netlify\/functions\//,
  /(?:^|\/)functions\//,
  /(?:^|\/)server\//,
  /(?:^|\/)backend\//,
  /(?:^|\/)api\//,
  /(?:^|\/)scripts\//,
  /(?:^|\/)app\/(?:.*\/)?route\.[cm]?[jt]sx?$/,
  /(?:^|\/)middleware\.[cm]?[jt]s$/,
  /\.server\.[cm]?[jt]sx?$/,
  /(?:^|\/)[^/]+\.config\.[cm]?[jt]s$/,
  /(?:^|\/)(?:test|tests|__tests__)\//,
  /\.(?:test|spec|unit)\.[cm]?[jt]sx?$/,
  /(?:^|\/)(?:fixtures|__fixtures__|__mocks__)\//,
];

const USE_SERVER = /^\s*['"]use server['"]/m;

/**
 * Best-effort guess of whether a file ends up in the browser bundle.
 * Errs on the side of "not client" to keep false positives low.
 */
export function isClientFile(file: SourceFile): boolean {
  if (!CODE_EXTENSIONS.test(file.path)) return false;
  if (NON_CLIENT_PATHS.some((re) => re.test(file.path))) return false;
  const head = file.lines.slice(0, 5).join('\n');
  return !USE_SERVER.test(head);
}

const SCRIPT_EXT = /\.[cm]?[jt]s$/;
const SCRIPTS_DIR = /(?:^|\/)scripts\//;
const ROOT_NOT_SCRIPT = /^(?:[^/]+\.config\.[cm]?[jt]s|middleware\.[cm]?[jt]s|[^/]+\.d\.ts)$/;
/** Files that can load a root-level script: HTML pages and code. */
const LOADER = /\.(?:html?|[cm]?[jt]sx?|vue|svelte|astro)$/;

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** True when another file loads `path` by name: <script src="main.js">, import './main', '@/main'... */
function isLoadedByAnotherFile(path: string, allFiles: SourceFile[]): boolean {
  const stem = escape(path.replace(SCRIPT_EXT, ''));
  const ref = new RegExp(
    String.raw`(?:['"\`/]${stem}\.[cm]?[jt]sx?|(?:\.|['"\`][@~])\/${stem})(?=['"\`?#])`,
  );
  return allFiles.some((f) => f.path !== path && LOADER.test(f.path) && ref.test(f.content));
}

const scriptCache = new WeakMap<SourceFile[], Map<string, boolean>>();

/**
 * One-off Node scripts that live in the repository but never reach the browser: files in
 * scripts/, and .js/.ts files in the root folder that no page or module loads (for example
 * apply-migrations.mjs). A key written in them is still leaked to anyone who can see the repo,
 * but the fix is the server one: rotate it and read it from an environment variable.
 */
export function isNodeScript(file: SourceFile, allFiles: SourceFile[]): boolean {
  if (!SCRIPT_EXT.test(file.path)) return false;
  if (SCRIPTS_DIR.test(file.path)) return true;
  if (file.path.includes('/') || ROOT_NOT_SCRIPT.test(file.path)) return false;
  let cache = scriptCache.get(allFiles);
  if (!cache) scriptCache.set(allFiles, (cache = new Map()));
  let result = cache.get(file.path);
  if (result === undefined) {
    result = !isLoadedByAnotherFile(file.path, allFiles);
    cache.set(file.path, result);
  }
  return result;
}

/** A file that ends up in the website: client code that is not a standalone Node script. */
export function isBrowserFile(file: SourceFile, allFiles: SourceFile[]): boolean {
  return isClientFile(file) && !isNodeScript(file, allFiles);
}

/** Env var prefixes that bundlers (Vite, Next.js, CRA, Expo, SvelteKit/Astro) copy into the website. */
export const PUBLIC_ENV_PREFIX = String.raw`\b(?:VITE|NEXT_PUBLIC|REACT_APP|EXPO_PUBLIC|PUBLIC)_`;

/**
 * Imports of the Supabase browser SDKs: `from '@supabase/supabase-js'`, `require("@supabase/ssr")`,
 * `import('@supabase/supabase-js')` and the older auth-helpers packages, also with npm:/jsr: specifiers, versions or CDN URLs.
 */
const SUPABASE_SDK_IMPORT =
  /(?:\bfrom\s*|\brequire\s*\(\s*|\bimport\s*\(\s*|\bimport\s+)['"`](?:npm:|jsr:|https?:\/\/[^'"`]*?\/)?@supabase\/(?:supabase-js|ssr|auth-helpers-[a-z]+)(?:@[^'"`/]*)?(?:\/[^'"`]*)?['"`]/;
/** <script src="https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2"> in a plain HTML page. */
const SUPABASE_SDK_SCRIPT = /<script[^>]+src=['"][^'"]*@supabase\/supabase-js/i;

/**
 * True when some browser file talks to Supabase through its SDK. Only then is the database reachable
 * from the website with the public key, which is what makes Row Level Security essential.
 * Supabase used only on the server, or plain Postgres (Prisma, Drizzle, Knex, Diesel...), returns false.
 */
export function usesSupabaseInBrowser(files: SourceFile[]): boolean {
  return files.some(
    (f) =>
      (isBrowserFile(f, files) && SUPABASE_SDK_IMPORT.test(f.content)) ||
      (f.path.endsWith('.html') && SUPABASE_SDK_SCRIPT.test(f.content)),
  );
}
