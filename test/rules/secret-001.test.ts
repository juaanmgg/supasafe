import { describe, expect, it } from 'vitest';
import { secret001 } from '../../src/rules/secrets/secret-001-hardcoded-api-keys.js';
import { scan } from '../../src/scanner.js';
import { realisticValue } from '../helpers/realistic.js';
import { runRule } from '../helpers/source.js';

// Fake keys. The ones GitHub push protection is strict about are assembled at runtime
// so the literal never appears in the repository.
const ANTHROPIC = 'sk-ant-api03-FAKE-TEST-000000000000000000000000000000000000000000000000';
const OPENAI_PROJ = 'sk-proj-FAKE-TEST-000000000000000000000000000000000000000000000000';
const OPENAI_LEGACY = 'sk-' + 'FAKETEST000000000000' + 'T3Blbk' + 'FJ' + 'FAKETEST000000000000';
const STRIPE = 'sk_' + 'live_' + 'FAKETEST0000000000000000';
const STRIPE_RESTRICTED = 'rk_' + 'live_' + 'FAKETEST0000000000000000';
const AWS = 'AKIA' + 'FAKETEST00000000';
const GITHUB = 'ghp_' + 'FAKETEST' + '0'.repeat(28);
const GITHUB_PAT = 'github_pat_' + 'FAKETEST_' + '0'.repeat(30);

const findings = (files: Record<string, string>) => runRule(secret001, files).findings;

describe('SECRET-001 positives', () => {
  it.each([
    ['Anthropic', ANTHROPIC],
    ['OpenAI', OPENAI_PROJ],
    ['OpenAI', OPENAI_LEGACY],
    ['Stripe', STRIPE],
    ['Stripe', STRIPE_RESTRICTED],
    ['AWS', AWS],
    ['GitHub', GITHUB],
    ['GitHub', GITHUB_PAT],
  ])('detects a hardcoded %s key', (provider, key) => {
    const res = findings({ 'src/config.ts': `// config\nexport const KEY = "${key}";\n` });
    expect(res).toHaveLength(1);
    expect(res[0]).toMatchObject({ ruleId: 'SECRET-001', file: 'src/config.ts', line: 2 });
    expect(res[0]?.details?.provider).toBe(provider);
  });

  it('detects keys in any text file, including .env.example and docs', () => {
    const res = findings({
      '.env.example': `OPENAI_API_KEY=${OPENAI_PROJ}`,
      'README.md': `Use this key: ${ANTHROPIC}`,
    });
    expect(res.map((f) => f.file).sort()).toEqual(['.env.example', 'README.md']);
  });

  it('reports every key on a line with its column', () => {
    const res = findings({ 'a.js': `const a='${ANTHROPIC}', b='${STRIPE}';` });
    expect(res).toHaveLength(2);
    expect(res[0]?.column).toBe(10);
  });

  it('does not report an Anthropic key twice (as OpenAI too)', () => {
    const res = findings({ 'a.js': `x = "${ANTHROPIC}"` });
    expect(res.map((f) => f.details?.provider)).toEqual(['Anthropic']);
  });
});

describe('SECRET-001 negatives', () => {
  it.each([
    ['env variable', 'const key = process.env.OPENAI_API_KEY;'],
    ['Vite env', 'const key = import.meta.env.VITE_ANTHROPIC_KEY;'],
    ['x placeholder', 'OPENAI_API_KEY=sk-proj-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'],
    ['your-key placeholder', 'ANTHROPIC_API_KEY=sk-ant-api03-your-key-goes-here-0000000000000000'],
    ['angle bracket placeholder', 'key: "sk_live_<YOUR_STRIPE_KEY>"'],
    ['too short to be a key', 'const id = "sk-proj-abc123";'],
    ['Stripe test key', 'const k = "sk_test_FAKETEST0000000000000000";'],
    ['Stripe publishable key', 'const k = "pk_live_FAKETEST0000000000000000";'],
    ['glued to other text', `const s = "task-proj-${'a'.repeat(40)}";`],
    ['AWS-like id inside a longer word', `id = "XAKIA${'A'.repeat(16)}"`],
    ['legacy-looking sk- without OpenAI marker', `k = "sk-${'a'.repeat(48)}"`],
  ])('ignores %s', (_name, line) => {
    expect(findings({ 'src/a.ts': line })).toEqual([]);
  });

  it('ignores lockfiles', () => {
    expect(findings({ 'package-lock.json': `"integrity": "${ANTHROPIC}"` })).toEqual([]);
  });
});

// Same kinds of negative controls as the secret-discovery eval of openai/codex-security: env
// references, placeholders, public keys, public identifiers and digests (ideas only, no code).
const PUBLIC_PEM =
  '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAFAKETESTFAKETESTFAKETESTFAKETESTFAKETEST000=\n-----END PUBLIC KEY-----';
const HEX64 = '0123456789abcdef'.repeat(4);

describe('SECRET-001 negative controls', () => {
  it.each([
    // References to the environment, in every language and config format.
    [
      'env: Python os.environ',
      'app/ai.py',
      'client = OpenAI(api_key=os.environ["OPENAI_API_KEY"])',
    ],
    ['env: Python os.getenv', 'app/ai.py', 'key = os.getenv("ANTHROPIC_API_KEY")'],
    ['env: Deno', 'supabase/functions/ai/index.ts', "const key = Deno.env.get('OPENAI_API_KEY');"],
    [
      'env: compose interpolation',
      'docker-compose.yml',
      '      - OPENAI_API_KEY=${OPENAI_API_KEY}',
    ],
    [
      'env: CI secret',
      '.github/workflows/ci.yml',
      '  OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}',
    ],
    // Placeholders, also in example env files.
    [
      'placeholder: YOUR_..._HERE and <replace-with-secret>',
      'examples/settings.env.example',
      'OPENAI_API_KEY=YOUR_OPENAI_API_KEY_HERE\nANTHROPIC_API_KEY=<replace-with-secret>',
    ],
    [
      'placeholder: REPLACE inside a key-shaped value',
      '.env.example',
      'OPENAI_API_KEY=sk-proj-REPLACE_WITH_YOUR_KEY_000000000000000000000000',
    ],
    ['placeholder: ellipsis', 'src/a.ts', '// the key looks like sk-ant-api03-...'],
    ['placeholder: asterisks', 'src/a.ts', `const k = "sk-proj-${'*'.repeat(40)}";`],
    ['placeholder: REDACTED', 'src/a.ts', `const k = "sk-ant-api03-REDACTED${'0'.repeat(32)}";`],
    ['placeholder: dummy', 'src/a.ts', `const k = "sk-proj-dummy${'0'.repeat(36)}";`],
    // Public keys and public identifiers.
    ['public key: PEM', 'config/public.pem', PUBLIC_PEM],
    ['public id: client id', 'src/constants.py', 'PUBLIC_CLIENT_ID = "delivery-worker"'],
    [
      'public id: Google OAuth client id',
      '.env',
      'GOOGLE_CLIENT_ID=1234-fake.apps.googleusercontent.com',
    ],
    [
      'public id: Stripe publishable key in a public env var',
      '.env',
      'VITE_STRIPE_PUBLISHABLE_KEY=pk_live_FAKETEST0000000000000000',
    ],
    [
      'public id: AWS account id and ARN',
      'src/a.ts',
      'const arn = "arn:aws:iam::123456789012:role/app";',
    ],
    ['public id: GitHub App client id', 'src/a.ts', 'const clientId = "Iv1.FAKETEST00000000";'],
    // Digests.
    ['digest: SHA-256', 'src/constants.py', `CONTENT_SHA256 = "${HEX64}"`],
    ['digest: git commit', 'src/a.ts', `const commit = "${HEX64.slice(0, 40)}";`],
    [
      'digest: SRI hash that contains AKIA',
      'index.html',
      '<script src="x.js" integrity="sha384-AKIAFAKETEST0000000AbCdEfGhIjKlMnOpQrStUvWxYz"></script>',
    ],
    [
      'digest: base64 blob that contains AKIA',
      'src/a.ts',
      'const b = "Zm9v+AKIAFAKETEST00000000/YmFy";',
    ],
  ])('ignores %s', (_name, path, content) => {
    expect(findings({ [path]: content })).toEqual([]);
  });

  it.each([
    ['ini', 'aws_access_key_id = ' + AWS],
    ['env', 'AWS_ACCESS_KEY_ID=' + AWS],
    ['quoted', `const id = "${AWS}";`],
    ['JSON', `{"accessKeyId":"${AWS}"}`],
  ])('still finds an AWS key id in %s', (_name, line) => {
    expect(findings({ 'config/aws.txt': line })).toHaveLength(1);
  });
});

describe('SECRET-001 in tests and docs', () => {
  it('is critical in docs when the key does not look like an example', () => {
    const key = `sk-proj-${realisticValue(48)}`;
    const res = findings({
      'README.md': `OPENAI_API_KEY=${key}`,
      'test/ai.test.ts': `k = '${key}'`,
    });
    expect(res.map((f) => [f.file, f.severity, f.details?.realInDocs])).toEqual([
      ['README.md', undefined, 'true'],
      ['test/ai.test.ts', 'medium', undefined],
    ]);
    const explain = secret001.text.en.explain;
    expect(typeof explain === 'function' && explain(res)).toContain(
      'README.md: this is documentation, but the value does not look like an example',
    );
    expect(JSON.stringify(res)).not.toContain(key);
  });

  const line = `const key = "${OPENAI_PROJ}";`;

  it.each([
    'src/lib/ai.test.ts',
    'src/lib/ai.spec.js',
    'scripts/maintenance/maintenance.unit.mjs',
    'src/__tests__/ai.ts',
    'test/setup.ts',
    'tests/e2e.py',
    'test/fixtures/keys.json',
    'fixtures/api.js',
    'docs/archive/SETUP.md',
    'README.md',
  ])('reports %s as medium instead of ignoring it', (path) => {
    const res = findings({ [path]: line });
    expect(res).toHaveLength(1);
    expect(res[0]?.severity).toBe('medium');
  });

  it('keeps regular files at the rule severity', () => {
    expect(findings({ 'src/lib/ai.ts': line })[0]?.severity).toBeUndefined();
  });

  it('still drops obvious placeholders in tests and docs', () => {
    expect(
      findings({
        'README.md': 'OPENAI_API_KEY=sk-proj-your-key-goes-here-000000000000000000000000',
        'src/ai.test.ts': 'const key = "sk-proj-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";',
      }),
    ).toEqual([]);
  });

  it('a medium finding in a test file uses the server fix', () => {
    expect(findings({ 'src/lib/ai.unit.ts': line })[0]?.details?.runsIn).toBe('server');
  });

  it('the explanation names the test and doc files', () => {
    const fs = findings({ 'README.md': line, 'src/lib/ai.ts': line });
    const explain = secret001.text.en.explain;
    const text = typeof explain === 'function' ? explain(fs) : explain;
    expect(text).toContain(
      '\nREADME.md: It looks like an example, but if it is a real key, it is already exposed.',
    );
    const plain = secret001.text.en.explain;
    const onlyCode = findings({ 'src/lib/ai.ts': line });
    expect(typeof plain === 'function' && plain(onlyCode)).not.toMatch(/README|ejemplo|example/);
  });
});

describe('SECRET-001 values that spell out the alphabet', () => {
  it('reports a key made of an alphabet run as medium, even in code', () => {
    const fake = 'sk_' + 'live_' + '51AbCdEfGhIjKlMnOpQrStUvWx';
    const res = findings({ 'deployment/cases/api.js': `const STRIPE_KEY = "${fake}";` });
    expect(res).toHaveLength(1);
    expect(res[0]?.severity).toBe('medium');
    expect(JSON.stringify(res)).not.toContain(fake);
  });

  it('keeps a real-looking key critical', () => {
    const res = findings({ 'src/api.js': `const k = "sk-proj-${realisticValue(48)}";` });
    expect(res.map((f) => f.severity)).toEqual([undefined]);
  });
});

describe('SECRET-001 never leaks the secret', () => {
  const [finding] = findings({ 'src/lib/claude.ts': `  'x-api-key': '${ANTHROPIC}',` });

  it('masks the evidence', () => {
    expect(finding?.evidence).toBe(`'x-api-key': 'sk-ant-****…0000',`);
    expect(JSON.stringify(finding)).not.toContain(ANTHROPIC);
  });

  it('fix and fixPrompt start with revoking the key', () => {
    const text = secret001.text.en;
    expect(text.fix([finding!])).toMatch(/^1\. (Revoke|Revoca)/);
    const prompt = text.fixPrompt([finding!]);
    expect(prompt).toMatch(/^Before changing any code, remind me to revoke/);
    expect(prompt).toContain('sk-ant-****…0000');
    expect(prompt).toContain('src/lib/claude.ts');
    expect(prompt).not.toContain(ANTHROPIC);
  });
});

describe('SECRET-001 fix depends on where the key runs', () => {
  const key = `const KEY = "${OPENAI_PROJ}";`;
  const browser = findings({ 'src/lib/ai.ts': key });
  const server = findings({ 'supabase/functions/summarize/index.ts': key });

  it('classifies files with the same browser/server split as SUPA-001', () => {
    expect(browser[0]?.details?.runsIn).toBe('browser');
    expect(server[0]?.details?.runsIn).toBe('server');
    expect(findings({ 'server/ai.ts': key })[0]?.details?.runsIn).toBe('server');
    expect(findings({ 'app/api/chat/route.ts': key })[0]?.details?.runsIn).toBe('server');
  });

  it('treats root-level Node scripts as server code, unless a page loads them', () => {
    expect(findings({ 'generate-images.mjs': key })[0]?.details?.runsIn).toBe('server');
    expect(
      findings({ 'app.js': key, 'index.html': '<script src="app.js"></script>' })[0]?.details
        ?.runsIn,
    ).toBe('browser');
  });

  it('treats a key assigned to a public env var as browser code, even in .env files', () => {
    expect(findings({ '.env.example': `VITE_OPENAI_KEY=${OPENAI_PROJ}` })[0]?.details?.runsIn).toBe(
      'browser',
    );
    expect(findings({ '.env.example': `OPENAI_API_KEY=${OPENAI_PROJ}` })[0]?.details?.runsIn).toBe(
      'server',
    );
  });

  describe('texts', () => {
    const envVarFix = /read it from the environment variable/;
    const browserSection = /These files run in the browser/;
    const prefixBan = /never give it a VITE_, NEXT_PUBLIC_, REACT_APP_ or EXPO_PUBLIC_ prefix/;
    const text = secret001.text.en;

    it('browser code: move the call to a backend, never "just use an env var"', () => {
      const prompt = text.fixPrompt(browser);
      expect(prompt).toMatch(browserSection);
      expect(prompt).toContain('Edge Function');
      expect(prompt).toContain('supabase.functions.invoke');
      expect(prompt).toMatch(prefixBan);
      expect(prompt).not.toMatch(envVarFix);
      const fix = text.fix(browser);
      expect(fix).toContain('Edge Function');
      expect(fix).toMatch(/VITE_, NEXT_PUBLIC_ (or|o) REACT_APP_/);
      expect(fix).not.toMatch(/\.env/);
    });

    it('server code: keep the environment variable fix', () => {
      const prompt = text.fixPrompt(server);
      expect(prompt).toMatch(envVarFix);
      expect(prompt).toContain('OPENAI_API_KEY');
      expect(prompt).not.toMatch(browserSection);
      expect(text.fix(server)).toContain('.env');
      expect(text.fix(server)).not.toContain('Edge Function');
    });

    it('mixed: one prompt with both sections, each listing its own files', () => {
      const mixed = [...browser, ...server];
      const prompt = text.fixPrompt(mixed);
      expect(prompt).toMatch(browserSection);
      expect(prompt).toMatch(envVarFix);
      expect(prompt).toContain('src/lib/ai.ts:1');
      expect(prompt).toContain('supabase/functions/summarize/index.ts:1');
      const fix = text.fix(mixed);
      expect(fix).toContain('src/lib/ai.ts:1');
      expect(fix).toContain('supabase/functions/summarize/index.ts:1');
    });
  });
});

describe('SECRET-001 on the fixtures', () => {
  it('finds exactly the two fake AI keys in the vulnerable fixture', async () => {
    const res = await scan('test/fixtures/vulnerable-vite-supabase', [secret001]);
    expect(res.findings.map((f) => `${f.file}:${f.line} ${f.details?.provider}`)).toEqual([
      'src/lib/ai.ts:1 OpenAI',
      'src/lib/claude.ts:2 Anthropic',
    ]);
  });

  it('finds nothing in the clean fixture', async () => {
    const res = await scan('test/fixtures/clean-vite-supabase', [secret001]);
    expect(res.findings).toEqual([]);
  });
});
