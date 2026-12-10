import { describe, expect, it } from 'vitest';
import { supa001 } from '../../src/rules/supabase/supa-001-service-role-client.js';
import {
  isClientFile,
  isNodeScript,
  usesSupabaseInBrowser,
} from '../../src/rules/shared/client-files.js';
import { scan } from '../../src/scanner.js';
import { runRule, source } from '../helpers/source.js';

// A full-length (43-character) but clearly fake HS256 signature.
const SIGNATURE = 'FAKE-TEST-SIGNATURE-' + '0'.repeat(23);

function fakeJwt(role: string): string {
  const b = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
  return `${b({ alg: 'HS256', typ: 'JWT' })}.${b({ iss: 'supabase', ref: 'fake-test', role })}.${SIGNATURE}`;
}
const SERVICE_JWT = fakeJwt('service_role');
const ANON_JWT = fakeJwt('anon');
const SB_SECRET = 'sb_' + 'secret_' + 'FAKE-TEST-000000000000000000';

const findings = (files: Record<string, string>) => runRule(supa001, files).findings;

describe('SUPA-001 positives', () => {
  it('detects a hardcoded service_role JWT in browser code', () => {
    const res = findings({ 'src/lib/supabase.ts': `const key = '${SERVICE_JWT}';` });
    expect(res).toHaveLength(1);
    expect(res[0]).toMatchObject({ file: 'src/lib/supabase.ts', line: 1 });
    expect(res[0]?.details?.kind).toBe('hardcoded');
  });

  it('detects a new-format sb_secret_ key in browser code', () => {
    expect(findings({ 'src/client.js': `createClient(url, "${SB_SECRET}")` })).toHaveLength(1);
  });

  it.each([
    ['Vite', 'src/admin.ts', 'import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY'],
    ['Next.js', 'components/Admin.tsx', 'process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY'],
    ['Create React App', 'src/App.jsx', 'process.env.REACT_APP_SERVICE_ROLE'],
    ['Expo', 'app/index.tsx', 'process.env.EXPO_PUBLIC_SUPABASE_SERVICE_ROLE_KEY'],
    [
      'SvelteKit',
      'src/routes/+page.svelte',
      "import { PUBLIC_SERVICE_ROLE_KEY } from '$env/static/public'",
    ],
    ['bracket access', 'src/admin.ts', "import.meta.env['VITE_SUPABASE_SERVICE_ROLE_KEY']"],
    ['optional chaining', 'src/admin.ts', 'process.env?.NEXT_PUBLIC_SERVICE_ROLE_KEY'],
    [
      'destructuring',
      'src/admin.ts',
      '{ VITE_SUPABASE_URL, VITE_SUPABASE_SERVICE_ROLE_KEY } = import.meta.env',
    ],
  ])('detects a public %s env var with the service_role key', (_fw, path, code) => {
    const res = findings({ [path]: `const k = ${code};` });
    expect(res).toHaveLength(1);
    expect(res[0]?.details?.kind).toBe('env');
  });

  it('reports a repeated env var only once per line', () => {
    const code =
      'const k = import.meta.env.VITE_SERVICE_ROLE ?? import.meta.env.VITE_SERVICE_ROLE;';
    expect(findings({ 'src/a.ts': code })).toHaveLength(1);
  });
});

describe('SUPA-001 negatives', () => {
  it('ignores the anon key, which is meant to be public', () => {
    expect(findings({ 'src/lib/supabase.ts': `const key = '${ANON_JWT}';` })).toEqual([]);
  });

  it('ignores tokens that look like JWTs but cannot be decoded', () => {
    expect(
      findings({ 'src/a.ts': 'const t = "eyJnotreallyajwt.eyJgarbagegarbage.signature00";' }),
    ).toEqual([]);
  });

  it('ignores env vars without a public prefix (server-only)', () => {
    expect(
      findings({ 'app/page.tsx': 'const k = process.env.SUPABASE_SERVICE_ROLE_KEY;' }),
    ).toEqual([]);
  });

  it.each([
    "console.error('VITE_SUPABASE_URL or VITE_SUPABASE_SERVICE_ROLE_KEY not found in .env');",
    'throw new Error(`Missing VITE_SUPABASE_SERVICE_ROLE_KEY`);',
    "const required = ['VITE_SUPABASE_URL', 'VITE_SUPABASE_SERVICE_ROLE_KEY'];",
    "logger.warn({ msg: 'never set NEXT_PUBLIC_SERVICE_ROLE_KEY' });",
  ])('ignores a name that only appears in a string: %s', (code) => {
    expect(findings({ 'src/a.ts': code })).toEqual([]);
  });

  it('ignores names destructured from something other than the environment', () => {
    expect(findings({ 'src/a.ts': 'const { VITE_SERVICE_ROLE_KEY } = config;' })).toEqual([]);
  });

  it('ignores mentions inside comments', () => {
    expect(
      findings({ 'src/a.ts': '// never expose VITE_SUPABASE_SERVICE_ROLE_KEY to the browser' }),
    ).toEqual([]);
  });

  it.each([
    'supabase/functions/admin/index.ts',
    'netlify/functions/admin.ts',
    'server/db.ts',
    'api/admin.ts',
    'pages/api/admin.ts',
    'app/api/admin/route.ts',
    'src/lib/db.server.ts',
    'middleware.ts',
    'vite.config.ts',
    'test/setup.ts',
    'src/admin.test.ts',
    'README.md',
    '.env.example',
  ])('does not count env var reads in non-browser file %s', (path) => {
    expect(findings({ [path]: 'const k = import.meta.env.VITE_SERVICE_ROLE;' })).toEqual([]);
  });

  it('ignores env var reads in files marked "use server"', () => {
    expect(
      findings({
        'app/actions.ts': `'use server';\nconst k = process.env.NEXT_PUBLIC_SERVICE_ROLE;`,
      }),
    ).toEqual([]);
  });

  it('ignores the public default key of local Supabase (supabase-demo)', () => {
    const b = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const demo = `${b({ alg: 'HS256' })}.${b({ iss: 'supabase-demo', role: 'service_role' })}.${SIGNATURE}`;
    expect(
      findings({ 'supabase/.env': `SERVICE_ROLE_KEY=${demo}`, 'src/a.ts': `k = '${demo}'` }),
    ).toEqual([]);
  });

  // Made-up test tokens, as found in e2e scripts of real apps.
  it.each([
    ['no issuer', { ref: 'fake-test', role: 'service_role' }, SIGNATURE],
    ['another issuer', { iss: 'my-app', ref: 'fake-test', role: 'service_role' }, SIGNATURE],
    ['no project ref', { iss: 'supabase', role: 'service_role' }, SIGNATURE],
    ['an empty project ref', { iss: 'supabase', ref: '', role: 'service_role' }, SIGNATURE],
    [
      'a short signature',
      { iss: 'supabase', ref: 'fake-test', role: 'service_role' },
      'FAKE-TEST-sig-0000000000000000000000000',
    ],
  ])('ignores a service_role JWT with %s', (_name, claims, signature) => {
    const b = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const jwt = `${b({ alg: 'HS256', typ: 'JWT' })}.${b(claims)}.${signature}`;
    expect(
      findings({
        'scripts/ci/guard.test.sh': `export SERVICE_ROLE_KEY="${jwt}"`,
        'src/a.ts': `k = '${jwt}'`,
      }),
    ).toEqual([]);
  });

  it('still finds a token with exactly 40 signature characters', () => {
    const b = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const jwt = `${b({ alg: 'HS256' })}.${b({ iss: 'supabase', ref: 'fake-test', role: 'service_role' })}.${'F'.repeat(40)}`;
    expect(findings({ 'src/a.ts': `k = '${jwt}'` })).toHaveLength(1);
  });
});

describe('SUPA-001 in any file of the repository', () => {
  it.each([
    'supabase/functions/admin/index.ts',
    'netlify/functions/admin.ts',
    'server/db.ts',
    'api/admin.ts',
    'app/api/admin/route.ts',
    'src/lib/db.server.ts',
    'vite.config.ts',
    'supabase/migrations/20240101000000_cron.sql',
    'docker-compose.yml',
    '.env',
    '.env.production',
    '.env.example',
    'config.json',
  ])('reports a hardcoded key in %s as critical, with the server fix', (path) => {
    const res = findings({ [path]: `SUPABASE_SERVICE_ROLE_KEY='${SERVICE_JWT}'` });
    expect(res).toHaveLength(1);
    expect(res[0]?.details?.runsIn).toBe('server');
    expect(res[0]?.severity).toBeUndefined();
  });

  it('treats an HTML page as browser code, but not a Supabase email template', () => {
    const page = `<script>const k = '${SERVICE_JWT}';</script>`;
    expect(findings({ 'crm.html': page })[0]?.details?.runsIn).toBe('browser');
    expect(findings({ 'supabase/templates/invite.html': page })[0]?.details?.runsIn).toBe('server');
  });

  it('reports a hardcoded key in files marked "use server" as server code', () => {
    const res = findings({ 'app/actions.ts': `'use server';\nconst k = '${SERVICE_JWT}';` });
    expect(res[0]?.details?.runsIn).toBe('server');
  });

  it.each(['test/setup.ts', 'src/admin.test.ts', 'README.md', 'docs/archive/SETUP.md'])(
    'reports %s as medium (tests and docs)',
    (path) => {
      expect(findings({ [path]: `key = '${SERVICE_JWT}'` })[0]?.severity).toBe('medium');
    },
  );

  it.each([
    ['.env', `VITE_SUPABASE_SERVICE_ROLE_KEY=${SERVICE_JWT}`],
    ['.env.production', `export NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY="${SERVICE_JWT}"`],
    ['Dockerfile', `ENV VITE_SERVICE_KEY=${SERVICE_JWT}`],
    ['netlify.toml', `VITE_ADMIN_KEY = "${SERVICE_JWT}"`],
  ])('in %s, a public-prefixed variable is reported as ending up in the website', (path, line) => {
    const res = findings({ [path]: line });
    expect(res).toHaveLength(1);
    expect(res[0]?.details?.runsIn).toBe('public-env');
  });

  it('reads gitignored .env files only for public-prefixed variables', () => {
    const res = runRule(
      supa001,
      { 'src/main.ts': 'x' },
      {
        '.env': `VITE_SUPABASE_SERVICE_ROLE_KEY=${SERVICE_JWT}\nSUPABASE_SERVICE_ROLE_KEY=${SERVICE_JWT}`,
        '.env.local': `SUPABASE_SERVICE_ROLE_KEY=${SERVICE_JWT}`,
      },
    ).findings;
    expect(res.map((f) => `${f.file}:${f.line} ${f.details?.runsIn}`)).toEqual([
      '.env:1 public-env',
    ]);
    expect(res[0]?.details?.gitignored).toBe('true');
    expect(res[0]?.evidence).not.toContain(SERVICE_JWT);
  });

  it('explains that a public variable ends up in the website', () => {
    const fs = findings({ '.env': `VITE_SUPABASE_SERVICE_ROLE_KEY=${SERVICE_JWT}` });
    const text = supa001.text.en;
    const explain = typeof text.explain === 'function' ? text.explain(fs) : text.explain;
    expect(explain).toMatch(/\.env: .*ends up in the website/);
    expect(text.fix(fs)).toMatch(/^1\. Rotate/);
    expect(text.fix(fs)).toMatch(/VITE_, NEXT_PUBLIC_, REACT_APP_/);
    expect(text.fixPrompt(fs)).not.toContain(SERVICE_JWT);
  });

  it('the server fix explains how to keep the key out of each kind of file', () => {
    const fs = findings({
      'supabase/functions/admin/index.ts': `const k = '${SERVICE_JWT}';`,
      'supabase/migrations/1_cron.sql': `select net.http_post(headers := '{"Authorization": "Bearer ${SERVICE_JWT}"}');`,
      '.env': `SUPABASE_SERVICE_ROLE_KEY=${SERVICE_JWT}`,
    });
    const fix = supa001.text.en.fix(fs);
    expect(fix).toContain('supabase secrets set');
    expect(fix).toContain('Supabase Vault');
    expect(fix).toContain('git rm --cached');
    expect(fix).not.toContain('anon/publishable');
    const prompt = supa001.text.en.fixPrompt(fs);
    expect(prompt).toContain('vault.decrypted_secrets');
    expect(prompt).not.toContain(SERVICE_JWT);
  });
});

describe('SUPA-001 in Node scripts (repo root and scripts/)', () => {
  const SCRIPT = `import { createClient } from '@supabase/supabase-js';\nconst key = '${SERVICE_JWT}';`;

  it.each([
    'apply-migrations.mjs',
    'cleanup-users.js',
    'initialize_supabase.ts',
    'scripts/seed.ts',
  ])('reports a hardcoded key in %s as a script, still critical', (path) => {
    const res = findings({ [path]: SCRIPT, 'index.html': '<script src="/src/main.tsx"></script>' });
    expect(res).toHaveLength(1);
    expect(res[0]).toMatchObject({ file: path, line: 2 });
    expect(res[0]?.details).toMatchObject({ kind: 'hardcoded', runsIn: 'script' });
    expect(res[0]?.severity).toBeUndefined();
  });

  it('ignores scripts that read the key from the environment, even with a public prefix', () => {
    expect(
      findings({
        'check-user.mjs': 'const key = process.env.VITE_SUPABASE_SERVICE_ROLE_KEY;',
        'scripts/a.ts': 'const key = process.env.SUPABASE_SERVICE_ROLE_KEY;',
      }),
    ).toEqual([]);
  });

  it.each([
    ['an HTML page', { 'index.html': '<script type="module" src="/main.js"></script>' }],
    ['a relative script tag', { 'index.html': '<script src="main.js"></script>' }],
    ['an import', { 'src/app.ts': "import { supabase } from '../main';" }],
    ['an import with extension', { 'other.js': "import './main.js';" }],
  ])('treats a root file loaded by %s as browser code', (_how, loader) => {
    const res = findings({ 'main.js': `const key = '${SERVICE_JWT}';`, ...loader });
    expect(res[0]?.details?.runsIn).toBe('browser');
  });

  it('isNodeScript: root .js/.ts files nobody loads, and everything in scripts/', () => {
    const all = [source('a.mjs', ''), source('b.ts', ''), source('scripts/c.js', '')];
    expect(all.map((f) => isNodeScript(f, all))).toEqual([true, true, true]);
    const notScripts = [
      source('vite.config.ts', ''),
      source('middleware.ts', ''),
      source('vite-env.d.ts', ''),
      source('App.tsx', ''),
      source('src/main.ts', ''),
      source('package.json', ''),
    ];
    expect(notScripts.map((f) => isNodeScript(f, notScripts))).toEqual(notScripts.map(() => false));
    // A package that happens to share the file name is not a reference to it.
    const withPackage = [source('get.js', ''), source('src/x.ts', "import get from 'lodash/get';")];
    expect(isNodeScript(withPackage[0]!, withPackage)).toBe(true);
  });

  it('Supabase used only from root scripts is not "used from the browser"', () => {
    const files = [
      source('apply.mjs', "import { createClient } from '@supabase/supabase-js';"),
      source('src/main.tsx', "import App from './App';"),
    ];
    expect(usesSupabaseInBrowser(files)).toBe(false);
  });

  it('gives the server fix, without moving code to a backend', () => {
    const fs = findings({ 'apply.mjs': SCRIPT });
    const text = supa001.text.en;
    const fix = text.fix(fs);
    const prompt = text.fixPrompt(fs);
    const explain = typeof text.explain === 'function' ? text.explain(fs) : text.explain;
    expect(fix).toMatch(/^1\. Rotate/);
    expect(fix).toContain('process.env');
    expect(prompt).toMatch(/^Before changing any code, remind me to rotate/);
    expect(prompt).toContain('process.env');
    expect(prompt).toContain('apply.mjs:2');
    expect(prompt).not.toContain(SERVICE_JWT);
    for (const t of [fix, prompt, explain]) {
      expect(t).not.toMatch(/Edge Function|backend|functions\.invoke|anon\/publishable/);
    }
    expect(explain).toMatch(/repository|repositorio/);
  });

  it('mixes both fixes when there are browser and script findings', () => {
    const fs = findings({
      'apply.mjs': SCRIPT,
      'src/lib/supabase.ts': `const key = '${SERVICE_JWT}';`,
    });
    const fix = supa001.text.en.fix(fs);
    expect(fix).toContain('In the browser code (src/lib/supabase.ts)');
    expect(fix).toContain('In apply.mjs, delete the key');
    const prompt = supa001.text.en.fixPrompt(fs);
    expect(prompt).toContain('Edge Function');
    expect(prompt).toContain('These files do not run in the browser');
    const explain = supa001.text.en.explain;
    expect(typeof explain === 'function' && explain(fs)).toContain(
      'apply.mjs: this code does not run in the browser',
    );
  });
});

describe('isClientFile', () => {
  it('treats regular frontend files as client code', () => {
    for (const p of ['src/App.tsx', 'src/lib/supabase.ts', 'components/Nav.vue', 'app/page.tsx']) {
      expect(isClientFile(source(p, ''))).toBe(true);
    }
  });

  it.each(['backend/run-migrations.mjs', 'backend/scripts/check-rls.js', 'apps/backend/src/db.ts'])(
    'treats %s as server code (backend/ folder)',
    (p) => {
      expect(isClientFile(source(p, ''))).toBe(false);
    },
  );

  it('reports a key in backend/ with the server explanation', () => {
    const [f] = findings({ 'backend/run-migrations.mjs': `const key = '${SERVICE_JWT}';` });
    expect(f?.details?.runsIn).toBe('server');
  });
});

describe('SUPA-001 never leaks the secret', () => {
  const [finding] = findings({ 'src/lib/supabase.ts': `const key = '${SERVICE_JWT}';` });

  it('masks the evidence', () => {
    expect(finding?.evidence).not.toContain(SERVICE_JWT);
    expect(finding?.evidence).toContain('****…');
  });

  it('fix and fixPrompt start with rotating the key', () => {
    const text = supa001.text.en;
    expect(text.fix([finding!])).toMatch(/^1\. Rotate/);
    const prompt = text.fixPrompt([finding!]);
    expect(prompt).toMatch(/^Before changing any code, remind me to rotate/);
    expect(prompt).toContain(finding!.details!.masked!);
    expect(prompt).toContain('src/lib/supabase.ts');
    expect(prompt).not.toContain(SERVICE_JWT);
  });

  it('the fixPrompt forbids exposing the key through public env vars', () => {
    const prompt = supa001.text.en.fixPrompt([finding!]);
    expect(prompt).toMatch(
      /(never give it|no le pongas nunca) (a|el prefijo) VITE_, NEXT_PUBLIC_, REACT_APP_/,
    );
    expect(prompt).toContain('Edge Function');
  });
});

describe('SUPA-001 on the fixtures', () => {
  it('finds the hardcoded key and the VITE_ env var in the vulnerable fixture', async () => {
    const res = await scan('test/fixtures/vulnerable-vite-supabase', [supa001]);
    expect(res.findings.map((f) => `${f.file}:${f.line} ${f.details?.kind}`)).toEqual([
      'src/lib/admin.ts:6 env',
      'src/lib/supabase.ts:4 hardcoded',
    ]);
  });

  it('finds nothing in the clean fixture (anon key, service_role only in an edge function)', async () => {
    const res = await scan('test/fixtures/clean-vite-supabase', [supa001]);
    expect(res.findings).toEqual([]);
  });
});
