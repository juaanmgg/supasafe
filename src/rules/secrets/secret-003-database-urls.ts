import { maskLine, maskSecret } from '../../mask.js';
import type { Finding, Lang, Rule, SourceFile } from '../../types.js';
import { isBrowserFile, PUBLIC_ENV_PREFIX } from '../shared/client-files.js';
import { gitDetail, isEnvFile, withEnvGitNote } from '../shared/env-files.js';
import { isLocalHost } from '../shared/local-hosts.js';
import { at, bullets, detail as d } from '../shared/prompt.js';
import {
  isDoc,
  isTest,
  isTestOrDoc,
  looksLikeExample,
  PLACEHOLDER,
  REAL_IN_DOCS,
  withExampleNote,
} from '../shared/test-or-doc.js';

const ID = 'SECRET-003';

/**
 * scheme://user:password@host. The password cannot contain "/" or "@" (in a URL they must be
 * percent-encoded), which keeps "postgres://host:5432/db" from looking like user:password.
 */
const DB_URL =
  /\b(postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?):\/\/([^\s:/@'"`<>]+):([^\s/@'"`]+)@([^\s:/?#'"`,;)\\]+)/gi;

const LOCKFILE =
  /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lock)$/;

/** "your password" / "your project" in Spanish, Portuguese, French and German. */
const PLACEHOLDER_I18N =
  /contrase|senha|passwort|mot_?de_?passe|^(?:tu|su|seu|sua|ton|votre|dein)[_-]|[_.-](?:tu|su|seu|sua)[_-]/i;

/**
 * [YOUR-PASSWORD], <password>, {password}, ${DB_PASSWORD}, $PGPASSWORD, %s, ****, "password",
 * TU_CONTRASEÑA, SUA_SENHA... and one or two characters ("x"), which only appear in tests.
 */
function isPlaceholderPassword(pw: string): boolean {
  return (
    pw.length <= 2 ||
    PLACEHOLDER.test(pw) ||
    PLACEHOLDER_I18N.test(pw) ||
    /^[[{<$%]/.test(pw) ||
    /[\]}>]$/.test(pw) ||
    /^(?:password|passwd|pass|pwd|pw|secret|db_?password)$/i.test(pw)
  );
}

/**
 * Supabase hosts have a fixed shape: db.<20-letter project ref>.supabase.co, or the pooler
 * aws-0-<region>.pooler.supabase.com. Anything else (production.supabase.co) is made up.
 */
function isMadeUpSupabaseHost(host: string): boolean {
  const h = host.toLowerCase();
  if (h.endsWith('.supabase.co')) return !/^(?:db\.)?[a-z]{20}\.supabase\.co$/.test(h);
  if (h.endsWith('.supabase.com')) return !/^aws-\d+-[a-z0-9-]+\.pooler\.supabase\.com$/.test(h);
  return false;
}

/**
 * A real host name; not "host", "<host>", "${HOST}", "db.SEU_PROJETO.supabase.co"... Host names
 * have no "_" and are written in lowercase, so either one means it is a placeholder.
 */
function isPlaceholderHost(host: string): boolean {
  return (
    !/^[a-z0-9.-]+$/.test(host) ||
    isMadeUpSupabaseHost(host) ||
    PLACEHOLDER.test(host) ||
    PLACEHOLDER_I18N.test(host) ||
    /^(?:host|hostname|server|domain|db_?host)$/i.test(host) ||
    /(?:^|\.)example\.(?:com|org|net)$/i.test(host) ||
    /(?:^|\.)(?:project[-_]?ref|ref)\.supabase\.(?:co|com)$/i.test(host)
  );
}

/**
 * A real Supabase project: db.<20-letter ref>.supabase.co (or <ref>.supabase.co), or the pooler
 * with the user postgres.<ref>. A password for it is never just an example, even in a README.
 */
function isRealSupabaseProject(host: string, user: string): boolean {
  const h = host.toLowerCase();
  return (
    /^(?:db\.)?[a-z]{20}\.supabase\.co$/.test(h) ||
    (/^aws-\d+-[a-z0-9-]+\.pooler\.supabase\.com$/.test(h) && /^postgres\.[a-z]{20}$/.test(user))
  );
}

/** VITE_DATABASE_URL=..., NEXT_PUBLIC_DB_URL: ... */
const PUBLIC_ASSIGNMENT = new RegExp(String.raw`${PUBLIC_ENV_PREFIX}[A-Z0-9_]*['"]?\s*[=:]`);

/** HTML pages are served to the browser; Supabase email templates (supabase/templates/) are not. */
const isHtmlPage = (path: string) =>
  /\.html?$/i.test(path) && !/(?:^|\/)supabase\//.test(path) && !isTestOrDoc(path);

type Place = 'browser' | 'public-env' | 'server';

/** Masks the password where it appears in the URL, and anywhere else on the line. */
function maskPassword(line: string, pw: string, index: number): string {
  const masked = maskSecret(pw);
  let out = line.slice(0, index) + masked + line.slice(index + pw.length);
  if (pw.length >= 4) out = out.split(pw).join(masked);
  return maskLine(out, []);
}

function check(file: SourceFile, place: Place): Finding[] {
  const findings: Finding[] = [];
  const test = isTest(file.path);
  const doc = isDoc(file.path);
  file.lines.forEach((line, i) => {
    if (line.length > 2000) return; // minified bundles
    const linePlace: Place =
      place !== 'browser' && PUBLIC_ASSIGNMENT.test(line) ? 'public-env' : place;
    for (const m of line.matchAll(DB_URL)) {
      const [, scheme, user, pw, host] = m as unknown as [string, string, string, string, string];
      if (isPlaceholderPassword(pw) || isPlaceholderHost(host)) continue;
      const local = isLocalHost(host);
      // Docs only drop to medium when the URL looks like an example.
      const example = test || (doc && !isRealSupabaseProject(host, user) && looksLikeExample(pw));
      const pwIndex = (m.index ?? 0) + m[0].length - host.length - 1 - pw.length;
      findings.push({
        ruleId: ID,
        file: file.path,
        line: i + 1,
        column: (m.index ?? 0) + 1,
        ...(local ? { severity: 'low' as const } : example && { severity: 'medium' as const }),
        evidence: maskPassword(line, pw, pwIndex),
        details: {
          scheme: scheme.toLowerCase(),
          host,
          masked: maskSecret(pw),
          runsIn: linePlace,
          ...(local && { local: 'true' }),
          ...(/\.supabase\.(?:co|com)$/i.test(host) && { supabase: 'true' }),
          ...(doc && !local && !example && REAL_IN_DOCS),
          ...gitDetail(file),
        },
      });
    }
  });
  return findings;
}

function placeOf(file: SourceFile, allFiles: SourceFile[]): Place {
  return isBrowserFile(file, allFiles) || isHtmlPage(file.path) ? 'browser' : 'server';
}

/**
 * Files in the repository, plus browser code even if git does not track it (it is published with
 * the website). A .env that only exists on this computer is where the URL should be.
 */
function checkFiles(files: SourceFile[], allFiles: SourceFile[]): Finding[] {
  return files.flatMap((f) => {
    const place = placeOf(f, allFiles);
    const findings = check(f, place);
    return f.tracked === false ? findings.filter((x) => d(x, 'runsIn') !== 'server') : findings;
  });
}

/** Gitignored .env files: only URLs in public-prefixed variables, which the build publishes. */
function checkIgnoredEnv(file: SourceFile): Finding[] {
  return check({ ...file, tracked: undefined }, 'server')
    .filter((f) => d(f, 'runsIn') === 'public-env')
    .map((f) => ({ ...f, details: { ...f.details, gitignored: 'true' } }));
}

// ------------------------------------------------------------------ texts

const split = (fs: Finding[]) => ({
  browser: fs.filter((f) => d(f, 'runsIn') === 'browser'),
  publicEnv: fs.filter((f) => d(f, 'runsIn') === 'public-env'),
  server: fs.filter((f) => d(f, 'runsIn') === 'server'),
});
const where = (fs: Finding[]) => [...new Set(fs.map((f) => f.file))].join(', ');
const numbered = (steps: string[]) => steps.map((s, i) => `${i + 1}. ${s}`).join(' ');
const isLocal = (f: Finding) => d(f, 'local') === 'true';

const T = {
  en: {
    explain:
      'A database connection URL with its password (postgres://user:password@host) is written in ' +
      'a file of your project. Whoever has it can connect straight to your database and read, ' +
      'change or delete everything, skipping your app and its security rules: the database user ' +
      'in these URLs (postgres in Supabase) ignores Row Level Security. Deleting the line is not ' +
      'enough, because it stays in the git history.',
    browser: 'this code runs in the browser, so the password is sent to every visitor.',
    publicEnv:
      'the URL is in a variable with a public prefix (VITE_, NEXT_PUBLIC_, REACT_APP_...), which ' +
      'the build copies into the published website.',
    local:
      'it points to your own machine (localhost or a local container), so the risk is low as long ' +
      'as this password is never used for a real database.',
    reset:
      'Reset the database password now: in Supabase, Project Settings → Database → Reset database ' +
      'password; with another provider, in its dashboard. Then update it wherever the app uses it.',
    resetLocal:
      'If this password is also used for a real database, reset it (in Supabase: Project ' +
      'Settings → Database → Reset database password).',
    server: (files: string) =>
      `In ${files}, delete the URL and read it from an environment variable (for example ` +
      'DATABASE_URL, with no VITE_/NEXT_PUBLIC_ prefix), stored in a .env file listed in ' +
      '.gitignore and in your hosting settings. If a .env file with it is in git, remove it from ' +
      'the repository with git rm --cached.',
    browserFix: (files: string) =>
      `In ${files}, never connect to the database from the browser: use the Supabase client with ` +
      'the anon/publishable key and Row Level Security, or move the query to a backend (a ' +
      'Supabase Edge Function or an API route) that reads DATABASE_URL from the server ' +
      'environment. Remove any public-prefixed variable with the URL from .env and your hosting ' +
      'settings, and publish the website again.',
  },
};

function explain(fs: Finding[], lang: Lang): string {
  const t = T[lang];
  const { browser, publicEnv } = split(fs);
  const parts = [t.explain];
  if (browser.length > 0) parts.push(`${where(browser)}: ${t.browser}`);
  if (publicEnv.length > 0) parts.push(`${where(publicEnv)}: ${t.publicEnv}`);
  const local = fs.filter(isLocal);
  if (local.length > 0) parts.push(`${where(local)}: ${t.local}`);
  return withEnvGitNote(withExampleNote(parts.join('\n'), fs, lang), fs, lang, 'secret');
}

function fix(fs: Finding[], lang: Lang): string {
  const t = T[lang];
  const { browser, publicEnv, server } = split(fs);
  const steps = [fs.every(isLocal) ? t.resetLocal : t.reset];
  if (browser.length + publicEnv.length > 0)
    steps.push(t.browserFix(where([...browser, ...publicEnv])));
  if (server.length > 0) steps.push(t.server(where(server)));
  return numbered(steps);
}

function fixPrompt(fs: Finding[], lang: Lang): string {
  const t = T[lang];
  const { browser, publicEnv, server } = split(fs);
  const list = bullets(
    fs.map(
      (f) =>
        `${at(f)}: ${d(f, 'scheme')} URL to ${d(f, 'host')} (password starts with ${d(f, 'masked')})`,
    ),
  );
  const steps = [];
  if (browser.length + publicEnv.length > 0)
    steps.push(t.browserFix(where([...browser, ...publicEnv])));
  if (server.length > 0) steps.push(t.server(where(server)));
  const reset = fs.every(isLocal) ? t.resetLocal : t.reset;
  return (
    `My project has database connection URLs with the password written in them:\n${list}\n` +
    `Before changing any code, remind me to do this: ${reset}\n` +
    `Then fix the code:\n${numbered(steps)}\n` +
    'If the app needs the database at runtime, read DATABASE_URL from the environment and stop ' +
    'with a clear error if it is missing. Do not write any real or made-up password in the code.'
  );
}

export const secret003: Rule = {
  id: ID,
  severity: 'critical', // tests and docs: medium; localhost and local containers: low
  category: 'secrets',
  appliesTo: (file) => !LOCKFILE.test(file.path),
  check: ({ files, allFiles, ignoredEnvFiles = [] }) => ({
    findings: [
      ...checkFiles(files, allFiles),
      ...ignoredEnvFiles.filter((f) => isEnvFile(f.path)).flatMap(checkIgnoredEnv),
    ],
  }),
  text: {
    en: {
      title: 'Database password written in a connection URL',
      explain: (fs) => explain(fs, 'en'),
      fix: (fs) => fix(fs, 'en'),
      fixPrompt: (fs) => fixPrompt(fs, 'en'),
    },
  },
};
