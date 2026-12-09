import { describe, expect, it } from 'vitest';
import { secret004 } from '../../src/rules/secrets/secret-004-private-keys.js';
import { scan } from '../../src/scanner.js';
import { runRule } from '../helpers/source.js';

// Clearly fake key bodies: valid base64 characters, but not a key.
const BODY_LINES = Array.from({ length: 5 }, (_, i) => `FAKETEST${i}`.padEnd(64, 'A'));
const BODY = BODY_LINES.join('');
const pem = (label: string, lines = BODY_LINES) =>
  [`-----BEGIN ${label}-----`, ...lines, `-----END ${label}-----`].join('\n');

const findings = (files: Record<string, string>, tracked: Record<string, boolean> = {}) =>
  runRule(secret004, files, {}, tracked).findings;

describe('SECRET-004 positives', () => {
  it.each([
    ['PKCS#8', 'PRIVATE KEY', 'PKCS#8'],
    ['RSA', 'RSA PRIVATE KEY', 'RSA'],
    ['EC', 'EC PRIVATE KEY', 'EC'],
    ['OpenSSH', 'OPENSSH PRIVATE KEY', 'OPENSSH'],
    ['encrypted', 'ENCRYPTED PRIVATE KEY', 'ENCRYPTED'],
    ['PGP', 'PGP PRIVATE KEY BLOCK', 'PGP'],
  ])('finds a %s key in a .pem file', (_name, label, type) => {
    const res = findings({ 'certs/server.pem': pem(label) });
    expect(res).toHaveLength(1);
    expect(res[0]).toMatchObject({ line: 1, column: 1, details: { type } });
    expect(res[0]?.severity).toBeUndefined(); // critical
  });

  it('finds a key with armor headers (encrypted PEM, PGP)', () => {
    const lines = ['Proc-Type: 4,ENCRYPTED', 'DEK-Info: AES-128-CBC,FAKETEST', '', ...BODY_LINES];
    expect(findings({ 'key.pem': pem('RSA PRIVATE KEY', lines) })).toHaveLength(1);
  });

  it('finds a Firebase / Google service account key in JSON with \\n escapes', () => {
    const value = `-----BEGIN PRIVATE KEY-----\\n${BODY_LINES.join('\\n')}\\n-----END PRIVATE KEY-----\\n`;
    const json = `{\n  "type": "service_account",\n  "private_key": "${value}",\n  "client_email": "x@fake-test.iam.gserviceaccount.com"\n}`;
    const res = findings({ 'firebase-admin.json': json });
    expect(res.map((f) => f.line)).toEqual([3]);
  });

  it('finds a key in a template string and in a .env value', () => {
    expect(findings({ 'server/sign.ts': `const key = \`${pem('PRIVATE KEY')}\`;` })).toHaveLength(
      1,
    );
    const env = `JWT_PRIVATE_KEY="-----BEGIN PRIVATE KEY-----\\n${BODY}\\n-----END PRIVATE KEY-----"`;
    expect(findings({ '.env': env })).toHaveLength(1);
  });

  it('finds a key built by string concatenation', () => {
    const code = [
      "const key = '-----BEGIN RSA PRIVATE KEY-----\\n' +",
      ...BODY_LINES.map((l) => `  '${l}\\n' +`),
      "  '-----END RSA PRIVATE KEY-----';",
    ].join('\n');
    expect(findings({ 'server/key.js': code })).toHaveLength(1);
  });

  it('reports every key in a file', () => {
    expect(
      findings({ 'keys.pem': `${pem('PRIVATE KEY')}\n${pem('EC PRIVATE KEY')}` }),
    ).toHaveLength(2);
  });
});

describe('SECRET-004 severity', () => {
  it.each(['test/keys/server.pem', 'fixtures/jwt.key', 'src/__tests__/sign.ts', 'docs/SSH.md'])(
    'is medium in tests, fixtures and docs: %s',
    (path) => {
      expect(findings({ [path]: pem('PRIVATE KEY') })[0]?.severity).toBe('medium');
    },
  );
});

describe('SECRET-004 local development certificates', () => {
  it.each([
    'localhost-key.pem',
    'certs/localhost+2-key.pem',
    'myapp.local-key.pem',
    'test/localhost-key.pem',
  ])('is low for %s', (path) => {
    expect(findings({ [path]: pem('PRIVATE KEY') })[0]?.severity).toBe('low');
  });

  it.each(['localhost.pem', 'server-key.pem', 'localhost-key.pem.bak', 'prod.example.com-key.pem'])(
    'keeps the usual severity for %s',
    (path) => {
      expect(findings({ [path]: pem('PRIVATE KEY') })[0]?.severity).toBeUndefined();
    },
  );

  it('explains why the risk is low', () => {
    const fs = findings({
      'localhost-key.pem': pem('PRIVATE KEY'),
      'server.pem': pem('PRIVATE KEY'),
    });
    const explain = secret004.text.en.explain;
    const text = typeof explain === 'function' ? explain(fs) : explain;
    expect(text).toContain('localhost-key.pem: this is the key of a local development certificate');
    expect(text).not.toContain('server.pem:');
  });
});

describe('SECRET-004 negatives', () => {
  it.each([
    ['public key', pem('PUBLIC KEY')],
    ['RSA public key', pem('RSA PUBLIC KEY')],
    ['certificate', pem('CERTIFICATE')],
    ['OpenSSH public key', `ssh-ed25519 ${BODY} me@laptop`],
    [
      'marker in code',
      "if (pem.startsWith('-----BEGIN PRIVATE KEY-----')) return parse(pem);\nconst createPrivateKeyFromPemString = 1;",
    ],
    [
      'template',
      'const pem = `-----BEGIN PRIVATE KEY-----\\n${body}\\n-----END PRIVATE KEY-----`;',
    ],
    ['placeholder with an ellipsis', pem('PRIVATE KEY', ['MIIEvQIBADANBgkqhkiG9w0BAQEFAASC...'])],
    ['placeholder text', pem('PRIVATE KEY', ['YOUR_PRIVATE_KEY_HERE'])],
    [
      'JSON placeholder',
      '"private_key": "-----BEGIN PRIVATE KEY-----\\n...\\n-----END PRIVATE KEY-----\\n"',
    ],
    ['too short to be a key', pem('PRIVATE KEY', ['FAKETEST0000'])],
    ['regex', 'const re = /-----BEGIN (RSA )?PRIVATE KEY-----([\\s\\S]*?)-----END/;'],
  ])('ignores a %s', (_name, content) => {
    expect(findings({ 'src/a.ts': content })).toEqual([]);
  });

  it('ignores lockfiles', () => {
    expect(findings({ 'package-lock.json': pem('PRIVATE KEY') })).toEqual([]);
  });

  it('ignores key files that git does not track, and reports versioned ones', () => {
    const files = { 'local.pem': pem('PRIVATE KEY'), 'committed.pem': pem('PRIVATE KEY') };
    const res = findings(files, { 'local.pem': false, 'committed.pem': true });
    expect(res.map((f) => f.file)).toEqual(['committed.pem']);
  });
});

describe('SECRET-004 never shows the key', () => {
  const res = findings({
    'a.pem': pem('PRIVATE KEY'),
    'sa.json': `{"private_key": "-----BEGIN PRIVATE KEY-----\\n${BODY}\\n-----END PRIVATE KEY-----\\n"}`,
  });

  it('shows only the marker as evidence', () => {
    expect(res.map((f) => f.evidence)).toEqual([
      '-----BEGIN PRIVATE KEY-----',
      '{"private_key": "-----BEGIN PRIVATE KEY-----****…',
    ]);
  });

  it('keeps every line of the body out of the texts', () => {
    const t = secret004.text.en;
    const text = [
      typeof t.explain === 'function' ? t.explain(res) : t.explain,
      t.fix(res),
      t.fixPrompt(res),
    ].join('\n');
    for (const l of BODY_LINES) expect(text).not.toContain(l);
    expect(JSON.stringify(res)).not.toContain(BODY_LINES[0]);
  });
});

describe('SECRET-004 texts', () => {
  it('starts the fix by replacing the key', () => {
    const res = findings({ 'a.pem': pem('PRIVATE KEY') });
    expect(secret004.text.en.fix(res)).toMatch(/^1\. Treat the key as compromised/);
    expect(secret004.text.en.fixPrompt(res)).toContain('a.pem:1');
  });

  it('adds the example note for test files', () => {
    const res = findings({ 'test/key.pem': pem('PRIVATE KEY') });
    const explain = secret004.text.en.explain;
    expect(typeof explain === 'function' && explain(res)).toContain(
      'test/key.pem: It looks like an example',
    );
  });
});

describe('SECRET-004 on the fixtures', () => {
  it('finds nothing in the clean and vulnerable fixtures', async () => {
    for (const dir of [
      'test/fixtures/clean-vite-supabase',
      'test/fixtures/vulnerable-vite-supabase',
    ]) {
      expect((await scan(dir, [secret004])).findings).toEqual([]);
    }
  });
});
