import { excerpt, maskSecret } from '../../mask.js';
import type { Finding, Rule, SourceFile } from '../../types.js';
import { isBrowserFile, isNodeScript, PUBLIC_ENV_PREFIX } from '../shared/client-files.js';
import { at, bullets, detail as d } from '../shared/prompt.js';
import { gitDetail, isEnvFile, withEnvGitNote } from '../shared/env-files.js';
import { isTestOrDoc, withExampleNote } from '../shared/test-or-doc.js';

const ID = 'SUPA-001';
const DASHBOARD = 'https://supabase.com/dashboard/project/_/settings/api-keys';

const JWT =
  /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.(eyJ[A-Za-z0-9_-]{10,})\.([A-Za-z0-9_-]{10,})/g;
const SECRET_KEY = /(?<![A-Za-z0-9_-])sb_secret_[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/g;
/** A JWT with whatever is glued before it. Starts only where a word starts, to stay linear. */
const GLUED_JWT =
  /(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{13,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g;
/** Any of the two kinds of key, also glued to other text. */
const anyKeyIn = (text: string): string[] => [
  ...(text.match(GLUED_JWT) ?? [])
    .filter((m) => m.includes('eyJ'))
    .map((m) => m.slice(m.indexOf('eyJ'))),
  ...(text.match(/sb_secret_[A-Za-z0-9_-]{20,}/g) ?? []),
];
/** Env var names with a prefix that the bundler ships to the browser. */
const PUBLIC_NAME = String.raw`${PUBLIC_ENV_PREFIX}[A-Z0-9_]*SERVICE_ROLE[A-Z0-9_]*\b`;
const ENV_OBJECT = String.raw`(?:\bimport\.meta\.env|\bprocess\.env)`;
/** Real reads only: import.meta.env.X, process.env?.X, import.meta.env['X']. */
const ENV_ACCESS = new RegExp(
  String.raw`${ENV_OBJECT}\s*(?:\?\.|\.)\s*(${PUBLIC_NAME})|${ENV_OBJECT}\s*(?:\?\.)?\[\s*['"\`](${PUBLIC_NAME})['"\`]\s*\]`,
  'g',
);
/** const { X } = import.meta.env;  import { X } from '$env/static/public' (SvelteKit). */
const ENV_BINDING = new RegExp(
  String.raw`\{([^{}]*)\}\s*(?:=\s*${ENV_OBJECT}\b|from\s*['"]\$env\/(?:static|dynamic)\/public['"])`,
  'g',
);
const NAME_IN_BINDING = new RegExp(PUBLIC_NAME, 'g');

/**
 * Public env vars with the service_role key that the code really reads. A name that only appears
 * in a string (an error message, a log) is not a read and does not ship the key.
 */
function envReads(line: string): { name: string; index: number }[] {
  const reads: { name: string; index: number }[] = [];
  for (const m of line.matchAll(ENV_ACCESS)) {
    const name = (m[1] ?? m[2])!;
    reads.push({ name, index: (m.index ?? 0) + m[0].lastIndexOf(name) });
  }
  for (const m of line.matchAll(ENV_BINDING)) {
    const start = (m.index ?? 0) + 1;
    for (const n of m[1]!.matchAll(NAME_IN_BINDING)) {
      reads.push({ name: n[0], index: start + (n.index ?? 0) });
    }
  }
  return reads.sort((a, b) => a.index - b.index);
}
const PLACEHOLDER = /x{4,}|your|example|placeholder|<|\.\.\./i;

const LOCKFILE =
  /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lock)$/;
/** VITE_SUPABASE_SERVICE_ROLE_KEY=..., NEXT_PUBLIC_X: ..., ENV VITE_X=... */
const PUBLIC_ASSIGNMENT = new RegExp(String.raw`${PUBLIC_ENV_PREFIX}[A-Z0-9_]*['"]?\s*[=:]`);

function claimsOf(payload: string): Record<string, unknown> | undefined {
  try {
    const claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as unknown;
    return typeof claims === 'object' && claims !== null
      ? (claims as Record<string, unknown>)
      : undefined;
  } catch {
    return undefined;
  }
}

/** HS256 signatures are 43 base64url characters; test tokens often have a short made-up one. */
const MIN_SIGNATURE = 40;

/**
 * A real service_role JWT issued by Supabase: role "service_role", iss "supabase", a project ref,
 * and a full-length signature. Anything else is a made-up test token, including the
 * "supabase-demo" key of local Supabase (supabase start), which is public and opens no project.
 */
function isServiceRoleJwt(payload: string, signature: string): boolean {
  const claims = claimsOf(payload);
  return (
    claims?.role === 'service_role' &&
    claims.iss === 'supabase' &&
    typeof claims.ref === 'string' &&
    claims.ref.length > 0 &&
    signature.length >= MIN_SIGNATURE
  );
}

function inLineComment(line: string, index: number): boolean {
  const before = line.slice(0, index);
  return before.includes('//') || /^\s*(?:\*|\/\*|#)/.test(line);
}

/**
 * Where the key ends up, which decides the explanation and the fix. "local-env" is a .env file
 * that git does not track, without a public prefix: the right place for the key.
 */
type Place = 'browser' | 'public-env' | 'server' | 'script' | 'local-env';

/** service_role JWTs and sb_secret_ keys written in a line, with their position. */
function keysIn(line: string): { key: string; index: number }[] {
  const keys: { key: string; index: number }[] = [];
  for (const m of line.matchAll(JWT)) {
    if (isServiceRoleJwt(m[1] ?? '', m[2] ?? '')) keys.push({ key: m[0], index: m.index ?? 0 });
  }
  for (const m of line.matchAll(SECRET_KEY)) {
    if (!PLACEHOLDER.test(m[0])) keys.push({ key: m[0], index: m.index ?? 0 });
  }
  return keys;
}

/**
 * A key written in any file of the repository is leaked to whoever can see the repository; in
 * browser code or in a public env var (VITE_...) it also ends up in the website. Browser code is
 * also checked for reads of public env vars that hold the key.
 */
function check(file: SourceFile, place: Place): Finding[] {
  const findings: Finding[] = [];
  const example = isTestOrDoc(file.path);
  // A .env file that only exists on this computer (git knows it and does not track it).
  const localEnv = isEnvFile(file.path) && file.tracked === false;
  file.lines.forEach((line, i) => {
    const base = { ruleId: ID, file: file.path, line: i + 1 };
    const keyPlace: Place =
      place !== 'browser' && PUBLIC_ASSIGNMENT.test(line)
        ? 'public-env'
        : place === 'server' && localEnv
          ? 'local-env'
          : place;

    for (const { key, index } of keysIn(line)) {
      findings.push({
        ...base,
        column: index + 1,
        ...(keyPlace === 'local-env'
          ? { severity: 'low' as const }
          : example && { severity: 'medium' as const }),
        evidence: excerpt(line, index, index + key.length, maskSecret(key)),
        details: {
          kind: 'hardcoded',
          masked: maskSecret(key),
          runsIn: keyPlace,
          ...gitDetail(file),
        },
      });
    }

    if (place !== 'browser') return;
    const seen = new Set<string>();
    for (const { name, index } of envReads(line)) {
      if (seen.has(name) || inLineComment(line, index)) continue;
      seen.add(name);
      findings.push({
        ...base,
        column: index + 1,
        evidence: excerpt(line, index, index + name.length, name),
        details: { kind: 'env', envVar: name, runsIn: 'browser' },
      });
    }
  });
  return findings;
}

/** Gitignored .env files: only keys in public-prefixed variables, which the build publishes. */
function checkIgnoredEnv(file: SourceFile): Finding[] {
  return check({ ...file, tracked: undefined }, 'server')
    .filter((f) => d(f, 'runsIn') === 'public-env')
    .map((f) => ({ ...f, details: { ...f.details, gitignored: 'true' } }));
}

/** HTML pages are served to the browser; Supabase email templates (supabase/templates/) are not. */
const isHtmlPage = (path: string) =>
  /\.html?$/i.test(path) && !/(?:^|\/)supabase\//.test(path) && !isTestOrDoc(path);

function placeOf(file: SourceFile, allFiles: SourceFile[]): Place {
  if (isNodeScript(file, allFiles)) return 'script';
  if (isBrowserFile(file, allFiles) || isHtmlPage(file.path)) return 'browser';
  return 'server';
}

const split = (fs: Finding[]) => ({
  browser: fs.filter((f) => d(f, 'runsIn') === 'browser'),
  publicEnv: fs.filter((f) => d(f, 'runsIn') === 'public-env'),
  server: fs.filter((f) => ['server', 'script'].includes(d(f, 'runsIn'))),
  localEnv: fs.filter((f) => d(f, 'runsIn') === 'local-env'),
});
/** The git note would repeat what the local-env text already says. */
const notLocal = (fs: Finding[]) => fs.filter((f) => d(f, 'runsIn') !== 'local-env');
const where = (fs: Finding[]) => [...new Set(fs.map((f) => f.file))].join(', ');
const numbered = (steps: string[]) => steps.map((s, i) => `${i + 1}. ${s}`).join(' ');
/** How to keep the key out of the code, depending on the kind of server file. */
function serverHow(fs: Finding[]): string {
  const files = fs.map((f) => f.file);
  const edge = files.some((p) => /(?:^|\/)supabase\/functions\//.test(p));
  const sql = files.some((p) => p.endsWith('.sql'));
  const env = files.some(isEnvFile);
  const other = files.some(
    (p) => !/(?:^|\/)supabase\/functions\//.test(p) && !p.endsWith('.sql') && !isEnvFile(p),
  );
  const ways = [
    edge &&
      'for Edge Functions, a secret set with "supabase secrets set" and read with Deno.env.get',
    other && 'for servers and scripts, an environment variable read with process.env',
    sql &&
      'for SQL (for example cron jobs that call your functions), Supabase Vault, read from vault.decrypted_secrets',
    env &&
      'for .env files, keep the file out of git: add it to .gitignore and remove it from the repository with git rm --cached',
  ];
  return ways.filter(Boolean).join('; ');
}

// ---------------------------------------------------------------- English

const EXPLAIN_KEY_EN =
  'The service_role key is the master key of your Supabase project: it ignores every security ' +
  'rule (Row Level Security). ';
const EXPLAIN_BROWSER_EN =
  'This file runs in the browser, so the key is sent to every visitor. Anyone can open the ' +
  'developer tools, copy it, and read, change or delete all the data in your database, including ' +
  'every user account.';
const EXPLAIN_PUBLIC_ENV_EN =
  'the key is saved in a variable with a public prefix (VITE_, NEXT_PUBLIC_, REACT_APP_...). The ' +
  'build copies those variables into the published website as soon as browser code uses them, so ' +
  'it ends up in the website where any visitor can take it.';
const EXPLAIN_LOCAL_ENV_EN =
  'the key is where it should be: a .env file that only exists on your computer and is not in ' +
  'git. Make sure it is never committed: add the file to .gitignore.';
const EXPLAIN_SERVER_EN =
  'this code does not run in the browser, but the key is written in the file: anyone who can see ' +
  'the repository (a public GitHub repo, a collaborator, a copy of the project) can copy it and ' +
  'read, change or delete all the data in your database. Deleting the line is not enough, because ' +
  'the key stays in the git history.';

function explainEn(fs: Finding[]): string {
  const { browser, publicEnv, server, localEnv } = split(fs);
  const parts = [EXPLAIN_KEY_EN + (browser.length > 0 ? EXPLAIN_BROWSER_EN : '')];
  if (publicEnv.length > 0) parts.push(`${where(publicEnv)}: ${EXPLAIN_PUBLIC_ENV_EN}`);
  if (server.length > 0) parts.push(`${where(server)}: ${EXPLAIN_SERVER_EN}`);
  if (localEnv.length > 0) parts.push(`${where(localEnv)}: ${EXPLAIN_LOCAL_ENV_EN}`);
  const text = withExampleNote(parts.join('\n').trim(), fs, 'en');
  return withEnvGitNote(text, notLocal(fs), 'en', 'key');
}

const ROTATE_EN =
  'Rotate the key now in the Supabase dashboard (Project Settings → API Keys): create a new ' +
  'secret key and disable the exposed one (for the old JWT service_role key, disable the legacy ' +
  'keys or rotate the JWT secret).';

function fixEn(fs: Finding[]): string {
  const { browser, publicEnv, server, localEnv } = split(fs);
  // A key that never left this computer does not need rotating.
  const steps = localEnv.length === fs.length ? [] : [ROTATE_EN];
  const onlyBrowser = publicEnv.length === 0 && server.length === 0;
  if (browser.length > 0) {
    steps.push(
      (onlyBrowser ? 'In browser code, use ' : `In the browser code (${where(browser)}), use `) +
        'only the anon/publishable key and protect your tables with Row Level Security.',
      'Move anything that really needs admin rights to a Supabase Edge Function that reads ' +
        'SUPABASE_SERVICE_ROLE_KEY from the server environment (no VITE_/NEXT_PUBLIC_ prefix).',
      'Delete any VITE_/NEXT_PUBLIC_ service_role variable from your .env and your hosting settings.',
    );
  }
  if (publicEnv.length > 0) {
    steps.push(
      `In ${where(publicEnv)}, delete the service_role variable with a public prefix: never give ` +
        'this key a VITE_, NEXT_PUBLIC_, REACT_APP_ or EXPO_PUBLIC_ prefix. Remove it from your ' +
        'hosting settings too and publish the website again. If something in the browser needs ' +
        'admin rights, move it to a Supabase Edge Function.',
    );
  }
  if (server.length > 0) {
    steps.push(
      `In ${where(server)}, delete the key from the file and keep it as a secret or environment ` +
        `variable without a public prefix: ${serverHow(server)}.`,
    );
  }
  if (localEnv.length > 0) {
    steps.push(
      `Keep the key in ${where(localEnv)}, but add the file to .gitignore so it is never ` +
        'committed. Never give the variable a VITE_, NEXT_PUBLIC_ or REACT_APP_ prefix.',
    );
  }
  return numbered(steps);
}

function fixPromptEn(fs: Finding[]): string {
  const { browser, publicEnv, server, localEnv } = split(fs);
  if (localEnv.length === fs.length) {
    return (
      `My Supabase service_role key is in a .env file that is not in git yet:\n` +
      bullets(localEnv.map((f) => `${at(f)} (it starts with ${d(f, 'masked')})`)) +
      `\nThat is the right place for it. Add the file to .gitignore so it is never committed, ` +
      `and check that no variable with this key has a VITE_, NEXT_PUBLIC_, REACT_APP_ or ` +
      `EXPO_PUBLIC_ prefix. Do not write the key anywhere else.`
    );
  }
  const why =
    browser.length + publicEnv.length > 0
      ? 'It has been (or can be) shipped to the browser, so removing it from the code is not enough.'
      : 'It is written in the repository, so anyone who can see it may already have it; removing ' +
        'it from the code is not enough, because it stays in the git history.';
  const parts = [
    `Before changing any code, remind me to rotate my Supabase service_role key in the Supabase ` +
      `dashboard (${DASHBOARD}): create a new secret key and disable the exposed one ` +
      `(for the legacy JWT key, disable legacy keys or rotate the JWT secret). ${why}`,
    'Then fix the code.',
  ];
  if (browser.length > 0) {
    parts.push(
      `These files run in the browser and use the service_role key:\n` +
        bullets(
          browser.map((f) =>
            d(f, 'kind') === 'env'
              ? `${at(f)}: through the public environment variable ${d(f, 'envVar')}`
              : `${at(f)}: hardcoded in the file (it starts with ${d(f, 'masked')})`,
          ),
        ) +
        `\nPlease:\n` +
        `1. Make the browser Supabase client use only the anon/publishable key ` +
        `(import.meta.env.VITE_SUPABASE_ANON_KEY or the NEXT_PUBLIC_ equivalent).\n` +
        `2. Find every operation that needed admin rights and move it to a Supabase Edge Function that ` +
        `reads SUPABASE_SERVICE_ROLE_KEY with Deno.env.get, checks that the caller is allowed, and is ` +
        `called from the frontend with supabase.functions.invoke.\n` +
        `3. Check that the tables used from the browser have Row Level Security enabled with policies ` +
        `based on auth.uid().\n` +
        `4. Never read the service_role key in frontend code, not even through an environment variable, and never give it a VITE_, NEXT_PUBLIC_, REACT_APP_ or EXPO_PUBLIC_ prefix: those variables are published in the website. Remove any such variable from .env and .env.example.`,
    );
  }
  if (publicEnv.length > 0) {
    parts.push(
      `These files store the service_role key in a variable with a public prefix, which the build ` +
        `copies into the website:\n` +
        bullets(publicEnv.map((f) => `${at(f)} (it starts with ${d(f, 'masked')})`)) +
        `\nFor them:\n` +
        `1. Delete that variable. Never give the service_role key a VITE_, NEXT_PUBLIC_, REACT_APP_ ` +
        `or EXPO_PUBLIC_ prefix, and check that no browser code reads it.\n` +
        `2. If something needs admin rights, do it in a Supabase Edge Function that reads ` +
        `SUPABASE_SERVICE_ROLE_KEY with Deno.env.get. Tell me to remove the variable from my ` +
        `hosting settings and publish the website again.`,
    );
  }
  if (server.length > 0) {
    parts.push(
      `These files do not run in the browser, but the service_role key is written in them:\n` +
        bullets(server.map((f) => `${at(f)} (it starts with ${d(f, 'masked')})`)) +
        `\nFor them:\n` +
        `1. Delete the key from the files and keep it as a secret or environment variable without ` +
        `a public prefix: ${serverHow(server)}. If it is missing at runtime, stop with a ` +
        `clear error; do not fall back to a value written in the code.\n` +
        `2. Make sure .env is in .gitignore and add SUPABASE_SERVICE_ROLE_KEY (without a value) ` +
        `to .env.example. Tell me how to set the secret without writing its value.`,
    );
  }
  if (localEnv.length > 0) {
    parts.push(
      `These .env files are not in git and are the right place for the key; just add them to ` +
        `.gitignore so they are never committed:\n` +
        bullets(localEnv.map(at)),
    );
  }
  parts.push('Do not write any real or made-up key values in the code.');
  return parts.join('\n');
}

export const supa001: Rule = {
  id: ID,
  severity: 'critical', // tests and docs: medium; untracked .env without a public prefix: low
  category: 'supabase',
  appliesTo: (file) => !LOCKFILE.test(file.path),
  secretsIn: anyKeyIn,
  check: ({ files, allFiles, ignoredEnvFiles = [] }) => ({
    findings: [
      ...files.flatMap((f) => check(f, placeOf(f, allFiles))),
      ...ignoredEnvFiles.flatMap(checkIgnoredEnv),
    ],
  }),
  text: {
    en: {
      title: 'Supabase admin key (service_role) exposed',
      explain: explainEn,
      fix: fixEn,
      fixPrompt: fixPromptEn,
    },
  },
};
