import { excerpt, maskSecret } from '../../mask.js';
import type { Finding, Rule, SourceFile } from '../../types.js';
import { isBrowserFile, PUBLIC_ENV_PREFIX } from '../shared/client-files.js';
import { at, bullets, detail as d, uniqueBy } from '../shared/prompt.js';
import { gitDetail, withEnvGitNote } from '../shared/env-files.js';
import {
  isDoc,
  isTest,
  hasAlphabetRun,
  looksLikeExample,
  PLACEHOLDER,
  REAL_IN_DOCS,
  withExampleNote,
} from '../shared/test-or-doc.js';

interface Provider {
  name: string;
  /** The key itself. To be reported, it must not be glued to other key-like characters. */
  shape: string;
  pattern?: RegExp;
  dashboard: string;
  envVar: string;
}

// Boundaries: a key must not be glued to other key-like characters.
const B = '(?<![A-Za-z0-9_-])';
const E = '(?![A-Za-z0-9_-])';

const PROVIDER_LIST: Provider[] = [
  {
    name: 'Anthropic',
    shape: 'sk-ant-[A-Za-z0-9_-]{32,}',
    dashboard: 'https://console.anthropic.com/settings/keys',
    envVar: 'ANTHROPIC_API_KEY',
  },
  {
    name: 'OpenAI',
    // Project/service-account/admin keys, plus legacy keys (which contain "T3BlbkFJ").
    shape:
      '(?:sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{32,}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})',
    dashboard: 'https://platform.openai.com/api-keys',
    envVar: 'OPENAI_API_KEY',
  },
  {
    name: 'Stripe',
    shape: '(?:sk|rk)_live_[A-Za-z0-9]{20,}',
    dashboard: 'https://dashboard.stripe.com/apikeys',
    envVar: 'STRIPE_SECRET_KEY',
  },
  {
    name: 'AWS',
    shape: '(?:AKIA|ASIA)[A-Z0-9]{16}',
    // Not inside a longer token or a base64 blob (an SRI hash such as "sha384-...AKIA...").
    pattern: /(?<![A-Za-z0-9+/-])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9+/])/g,
    dashboard: 'https://console.aws.amazon.com/iam/home#/security_credentials',
    envVar: 'AWS_ACCESS_KEY_ID',
  },
  {
    name: 'GitHub',
    shape: '(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})',
    dashboard: 'https://github.com/settings/tokens',
    envVar: 'GITHUB_TOKEN',
  },
];

const PROVIDERS = PROVIDER_LIST.map((p) => ({
  ...p,
  pattern: p.pattern ?? new RegExp(`${B}${p.shape}${E}`, 'g'),
}));

/** Any key, also glued to other text (two lines of a .env joined by a missing line break). */
const ANY_KEY = new RegExp(PROVIDER_LIST.map((p) => p.shape).join('|'), 'g');

const LOCKFILES = new Set([
  'package-lock.json',
  'npm-shrinkwrap.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'bun.lock',
]);

function appliesTo(file: SourceFile): boolean {
  const name = file.path.split('/').pop() ?? '';
  return !LOCKFILES.has(name);
}

const PUBLIC_ENV_NAME = new RegExp(String.raw`${PUBLIC_ENV_PREFIX}[A-Z0-9_]+`);

/**
 * Where the leaked key would be used. "browser" when the file ends up in the website
 * (same classification as SUPA-001; root-level Node scripts are not) or the key is assigned to a public env var such as
 * VITE_OPENAI_KEY=..., otherwise "server". The fix is different for each.
 */
function runsIn(file: SourceFile, allFiles: SourceFile[], line: string): 'browser' | 'server' {
  return isBrowserFile(file, allFiles) || PUBLIC_ENV_NAME.test(line) ? 'browser' : 'server';
}

function check(file: SourceFile, allFiles: SourceFile[]): Finding[] {
  const findings: Finding[] = [];
  // Tests: probably an example, but a real key there is exposed all the same. Docs: only when the
  // key looks like one; a real-looking key pasted into a README keeps the rule severity. Anywhere,
  // a key that spells out the alphabet ("AbCdEfGh...") was made up.
  const test = isTest(file.path);
  const doc = isDoc(file.path);
  file.lines.forEach((line, i) => {
    for (const p of PROVIDERS) {
      for (const m of line.matchAll(p.pattern)) {
        const secret = m[0];
        const start = m.index ?? 0;
        if (PLACEHOLDER.test(secret)) continue;
        const example = test || (doc && looksLikeExample(secret)) || hasAlphabetRun(secret);
        findings.push({
          ruleId: 'SECRET-001',
          file: file.path,
          line: i + 1,
          column: start + 1,
          ...(example && { severity: 'medium' as const }),
          evidence: excerpt(line, start, start + secret.length, maskSecret(secret)),
          details: {
            provider: p.name,
            masked: maskSecret(secret),
            dashboard: p.dashboard,
            envVar: p.envVar,
            runsIn: runsIn(file, allFiles, line),
            ...(doc && !example && REAL_IN_DOCS),
            ...gitDetail(file),
          },
        });
      }
    }
  });
  return findings;
}

const split = (fs: Finding[]) => ({
  browser: fs.filter((f) => d(f, 'runsIn') === 'browser'),
  server: fs.filter((f) => d(f, 'runsIn') !== 'browser'),
});
const uniq = (fs: Finding[], key: string) => [...new Set(fs.map((f) => d(f, key)))].join(', ');
const where = (fs: Finding[]) => fs.map(at).join(', ');
const andList = (fs: Finding[], key: string, and: string) => {
  const items = [...new Set(fs.map((f) => d(f, key)))];
  return items.length > 1
    ? `${items.slice(0, -1).join(', ')} ${and} ${items.at(-1)}`
    : (items[0] ?? '');
};
/** Prefixes a step with its scope, or capitalizes it when there is none. */
const scoped = (scope: string, text: string) =>
  scope ? `${scope}${text}` : text.charAt(0).toUpperCase() + text.slice(1);

// ---------------------------------------------------------------- English

function fixEn(fs: Finding[]): string {
  const { browser, server } = split(fs);
  const steps = [
    'Revoke (delete) the exposed key now in the provider dashboard and create a new one.',
  ];
  if (browser.length > 0) {
    const scope =
      server.length > 0 ? `For the code that runs in the browser (${where(browser)}): ` : '';
    steps.push(
      scoped(
        scope,
        `do not put the new key in browser code, not even through an environment variable. ` +
          'In Vite, Next.js and Create React App, variables that start with VITE_, NEXT_PUBLIC_ or ' +
          'REACT_APP_ are copied into your website, so the key would still be public.',
      ),
      'Move the call to the provider to a backend: a Supabase Edge Function or an API route on your ' +
        'server. Save the key there as a server secret (for example with "supabase secrets set").',
      'Make your frontend call that backend instead of calling the provider directly.',
    );
  }
  if (server.length > 0) {
    const scope =
      browser.length > 0 ? `For the code that runs on the server (${where(server)}): ` : '';
    steps.push(
      scoped(
        scope,
        `put the new key in a .env file that is listed in .gitignore and read it from an ` +
          'environment variable. Do not give that variable a VITE_, NEXT_PUBLIC_ or REACT_APP_ prefix.',
      ),
      "Add the same variable in your hosting provider's server settings.",
    );
  }
  return steps.map((s, i) => `${i + 1}. ${s}`).join(' ');
}

function fixPromptEn(fs: Finding[]): string {
  const { browser, server } = split(fs);
  const parts = [
    "Before changing any code, remind me to revoke these exposed API keys in each provider's " +
      'dashboard and create new ones: they have been exposed, so removing them from the code is not enough.\n' +
      bullets(
        uniqueBy(fs, 'masked').map(
          (f) => `${d(f, 'provider')} key starting with ${d(f, 'masked')}: ${d(f, 'dashboard')}`,
        ),
      ),
    'Then fix the code.',
  ];
  if (browser.length > 0) {
    parts.push(
      'These files run in the browser, so the key must not be in them at all:\n' +
        bullets(browser.map((f) => `${at(f)} (${d(f, 'provider')})`)) +
        '\nFor them:\n' +
        `1. Move each call to ${andList(browser, 'provider', 'and')} to a backend: a Supabase Edge Function ` +
        '(or an API route if the project already has a server). The backend reads the key from a ' +
        `server secret (${uniq(browser, 'envVar')}) and checks that the caller is signed in, so ` +
        'strangers cannot use it. Tell me how to set that secret (for example "supabase secrets set ' +
        'NAME=value") without writing the value.\n' +
        '2. Change the frontend so it calls that backend (for example with supabase.functions.invoke) ' +
        'instead of calling the provider directly, and delete the key from the browser code.\n' +
        '3. Do NOT read the key in frontend code through an environment variable, and never give it a ' +
        'VITE_, NEXT_PUBLIC_, REACT_APP_ or EXPO_PUBLIC_ prefix: those variables are published in the website.',
    );
  }
  if (server.length > 0) {
    parts.push(
      'These files run on the server:\n' +
        bullets(server.map((f) => `${at(f)} (${d(f, 'provider')})`)) +
        '\nFor them:\n' +
        `1. Remove the hardcoded key and read it from the environment variable ${uniq(server, 'envVar')} ` +
        'instead (process.env or Deno.env.get).\n' +
        '2. Make sure .env is in .gitignore and add each variable (without a value) to .env.example. ' +
        'Do not give these variables a VITE_, NEXT_PUBLIC_ or REACT_APP_ prefix.',
    );
  }
  parts.push('Do not write any real or made-up key values in the code.');
  return parts.join('\n');
}

const EXPLAIN_EN =
  'A secret API key is pasted straight into a file. Anyone who can see your code (a public repo, ' +
  'a teammate, or the browser if this file ends up in your website) can copy it and use your ' +
  'account: spend your credits, read your data or rack up charges in your name. Deleting the line ' +
  'is not enough, because the key stays in your git history and in any copy already made.';

export const secret001: Rule = {
  id: 'SECRET-001',
  severity: 'critical',
  category: 'secrets',
  appliesTo,
  secretsIn: (text) => text.match(ANY_KEY) ?? [],
  check: ({ files, allFiles }) => ({ findings: files.flatMap((f) => check(f, allFiles)) }),
  text: {
    en: {
      title: 'API key written directly in the code',
      explain: (fs) => withEnvGitNote(withExampleNote(EXPLAIN_EN, fs, 'en'), fs, 'en', 'key'),
      fix: fixEn,
      fixPrompt: fixPromptEn,
    },
  },
};
