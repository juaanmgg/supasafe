import { excerpt, maskSecret } from '../../mask.js';
import { NOT_IN_GIT, type Finding, type Lang, type Rule, type SourceFile } from '../../types.js';
import { isBrowserFile, PUBLIC_ENV_PREFIX } from '../shared/client-files.js';
import { gitDetail, isEnvFile, notInGitNote, withEnvGitNote } from '../shared/env-files.js';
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

/** Longer lines are minified bundles. */
const MAX_LINE = 2000;

/** What can follow an "@" that ends the password: a host, and then a port, a path or the end. */
const HOST = /^([a-z0-9.-]+)(?::\d+)?(?=[/?#,;)}\\'"`<\s]|$)/;
/**
 * Where a URL surely ends, or its query starts: an "@" after this belongs to something else (an
 * email, the next URL).
 */
const URL_END = /["'`<>\s,;=&|)\\{}]|:\/\//;
/** The usual names of a database container: a host for sure, although they have no dot or port. */
const CONTAINER = /^(?:localhost|db|database|postgres(?:ql)?|pg|mysql|mariadb|mongo(?:db)?)$/i;
/** Where the next URL on the same line starts. */
const NEXT_URL = /[,;|"'`][a-z][a-z0-9+]*:\/\//i;

interface DbUrl {
  scheme: string;
  user: string;
  pw: string;
  /** The password to show. When it is not clear where it ends, only its surest part is used. */
  masked: string;
  host: string;
  /** False when the "host" could be a piece of the password, so it must not be shown. */
  sureHost: boolean;
  start: number;
  end: number;
}

/**
 * Database URLs with a password. One that is not percent-encoded can contain "@" followed by any
 * symbol, so what comes after the first "@" is not always the host. When that does not look like
 * one (no dot or port, and not a usual container name), the last "@" of the URL with a host after it counts. If
 * there is any other "@" in the text that follows, the host is kept but not shown.
 */
function urlsIn(line: string): DbUrl[] {
  return [...line.matchAll(DB_URL)].map((m) => {
    const [all, scheme, user, pw, host] = m as unknown as [string, string, string, string, string];
    const start = m.index ?? 0;
    const end = start + all.length;
    const hostStart = end - host.length;
    const rest = line.slice(hostStart);
    const word = rest.split(/\s/, 1)[0]!.split(NEXT_URL, 1)[0]!;
    const url = { scheme, user, pw, masked: maskSecret(pw), host, start, end };

    const looksLikeHost =
      HOST.test(rest) &&
      (/\./.test(host) || CONTAINER.test(host) || /^[a-z0-9-]+:\d+\b/.test(rest));
    const tail = rest.split(URL_END, 1)[0]!;
    const at = tail.lastIndexOf('@');
    const last = HOST.exec(rest.slice(at + 1))?.[1];
    if (looksLikeHost || at === -1 || !last?.includes('.')) {
      return { ...url, sureHost: !word.includes('@') };
    }
    return {
      ...url,
      pw: `${pw}@${tail.slice(0, at)}`,
      host: last,
      sureHost: true,
      end: hostStart + at + 1 + last.length,
    };
  });
}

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

/** The URL with its password masked. The user is hidden too: it can repeat the password. */
const maskUrl = (scheme: string, masked: string, host: string) => `${scheme}://…:${masked}@${host}`;

function check(file: SourceFile, place: Place): Finding[] {
  const findings: Finding[] = [];
  const test = isTest(file.path);
  const doc = isDoc(file.path);
  file.lines.forEach((line, i) => {
    if (line.length > MAX_LINE) return;
    const linePlace: Place =
      place !== 'browser' && PUBLIC_ASSIGNMENT.test(line) ? 'public-env' : place;
    for (const { scheme, user, pw, masked, host, sureHost, start, end } of urlsIn(line)) {
      if (isPlaceholderPassword(pw) || isPlaceholderHost(host)) continue;
      const local = isLocalHost(host);
      const shownHost = sureHost ? host : '…';
      // Docs only drop to medium when the URL looks like an example.
      const example = test || (doc && !isRealSupabaseProject(host, user) && looksLikeExample(pw));
      findings.push({
        ruleId: ID,
        file: file.path,
        line: i + 1,
        column: start + 1,
        ...(local ? { severity: 'low' as const } : example && { severity: 'medium' as const }),
        evidence: excerpt(line, start, end, maskUrl(scheme, masked, shownHost)),
        details: {
          scheme: scheme.toLowerCase(),
          host: shownHost,
          masked,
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
    return f.tracked === false ? findings.filter((x) => !onlyLocal(x)) : findings;
  });
}

const onlyLocal = (f: Finding) => d(f, 'runsIn') === 'server';

/** What `checkFiles` leaves out because git does not track the file. */
const checkUntracked = (files: SourceFile[], allFiles: SourceFile[]): Finding[] =>
  files
    .filter((f) => f.tracked === false)
    .flatMap((f) => check(f, placeOf(f, allFiles)).filter(onlyLocal));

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
  secretsIn: (text) => (text.length > MAX_LINE ? [] : urlsIn(text).map((u) => u.pw)),
  check: ({ files, allFiles, ignoredEnvFiles = [] }) => ({
    findings: [
      ...checkFiles(files, allFiles),
      ...ignoredEnvFiles.filter((f) => isEnvFile(f.path)).flatMap(checkIgnoredEnv),
    ],
    coverage: notInGitNote(ID, checkUntracked(files, allFiles)),
  }),
  coverageText: {
    en: {
      [NOT_IN_GIT]: (note) =>
        'A database URL with its password is in files that git does not have yet, so it has not ' +
        'reached the repository, but your next commit could publish it. Add them to .gitignore, ' +
        `or move the URL to a .env file that is there: ${note.details?.files}`,
    },
  },
  text: {
    en: {
      title: 'Database password written in a connection URL',
      explain: (fs) => explain(fs, 'en'),
      fix: (fs) => fix(fs, 'en'),
      fixPrompt: (fs) => fixPrompt(fs, 'en'),
    },
  },
};
