import { execFileSync } from 'node:child_process';
import { describe, expect, it } from 'vitest';
import { secret001 } from '../../src/rules/secrets/secret-001-hardcoded-api-keys.js';
import { secret002 } from '../../src/rules/secrets/secret-002-weak-app-secrets.js';
import { supa001 } from '../../src/rules/supabase/supa-001-service-role-client.js';
import { scan } from '../../src/scanner.js';
import type { Rule } from '../../src/types.js';
import { runRule } from '../helpers/source.js';
import { makeProject } from '../helpers/tmp-project.js';

// A full-length (43-character) but clearly fake HS256 signature.
const SIGNATURE = 'FAKE-TEST-SIGNATURE-' + '0'.repeat(23);

function fakeJwt(role: string): string {
  const b = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
  return `${b({ alg: 'HS256', typ: 'JWT' })}.${b({ iss: 'supabase', ref: 'fake-test', role })}.${SIGNATURE}`;
}
const SERVICE_JWT = fakeJwt('service_role');
const OPENAI = 'sk-proj-FAKE-TEST-000000000000000000000000000000000000000000000000';

const CASES: [string, Rule, string][] = [
  // With a public prefix: an untracked .env still ends up in the website (see local-env below).
  ['SUPA-001', supa001, `VITE_SUPABASE_SERVICE_ROLE_KEY=${SERVICE_JWT}`],
  ['SECRET-001', secret001, `OPENAI_API_KEY=${OPENAI}`],
  ['SECRET-002', secret002, 'JWT_SECRET=secret'],
];

const explain = (rule: Rule, tracked?: boolean, content = '') => {
  const files = { '.env': content };
  const res = runRule(rule, files, {}, tracked === undefined ? {} : { '.env': tracked });
  const text = rule.text.en.explain;
  return { findings: res.findings, text: typeof text === 'function' ? text(res.findings) : text };
};

describe.each(CASES)('%s in .env files tracked or not by git', (_id, rule, content) => {
  it('says the secret is already exposed and must be rotated when the .env is versioned', () => {
    const en = explain(rule, true, content);
    expect(en.findings.map((f) => f.details?.git)).toEqual(['tracked']);
    expect(en.text).toMatch(/\.env: this \.env file is versioned in git/);
    expect(en.text).toContain('already exposed in the repository');
    expect(en.text).toContain('Rotating it is mandatory');
  });

  it('says it only exists locally when git does not track the .env', () => {
    const en = explain(rule, false, content);
    expect(en.findings.map((f) => f.details?.git)).toEqual(['untracked']);
    expect(en.text).toContain('only exists on your computer');
    expect(en.text).toContain('add it to .gitignore now');
    expect(en.text).not.toContain('versioned in git');
  });

  it('says nothing about git when it is unknown (no git repository)', () => {
    const { findings, text } = explain(rule, undefined, content);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.details?.git).toBeUndefined();
    expect(text).not.toMatch(/versioned in git|only exists on your computer/);
  });
});

describe('git status in other files', () => {
  it('is only reported for .env files', () => {
    const res = runRule(
      secret001,
      { 'server/ai.ts': `const k = '${OPENAI}';` },
      {},
      {
        'server/ai.ts': true,
      },
    );
    expect(res.findings).toHaveLength(1);
    expect(res.findings[0]?.details?.git).toBeUndefined();
  });

  it('SUPA-001: gitignored .env files get the public-prefix note, not the git one', () => {
    const res = runRule(supa001, {}, { '.env': `VITE_SUPABASE_SERVICE_ROLE_KEY=${SERVICE_JWT}` });
    expect(res.findings).toHaveLength(1);
    expect(res.findings[0]?.details).toMatchObject({ gitignored: 'true', runsIn: 'public-env' });
    expect(res.findings[0]?.details?.git).toBeUndefined();
  });

  it('SUPA-001: the fix asks for git rm --cached when the .env is in git', () => {
    const res = runRule(
      supa001,
      { '.env': `SUPABASE_SERVICE_ROLE_KEY=${SERVICE_JWT}` },
      {},
      {
        '.env': true,
      },
    );
    expect(supa001.text.en.fix(res.findings)).toContain('git rm --cached');
  });
});

describe('scanning a git repository', () => {
  it('reports a gitignored .env that was committed anyway as versioned', async () => {
    const p = makeProject({
      '.gitignore': '.env\n',
      '.env': `SUPABASE_SERVICE_ROLE_KEY=${SERVICE_JWT}`,
    });
    try {
      execFileSync('git', ['init', '-q'], { cwd: p.root, stdio: 'ignore' });
      execFileSync('git', ['add', '-f', '.env'], { cwd: p.root, stdio: 'ignore' });
      const res = await scan(p.root, [supa001]);
      expect(res.findings.map((f) => [f.file, f.severity, f.details?.git])).toEqual([
        ['.env', 'critical', 'tracked'],
      ]);
    } finally {
      p.cleanup();
    }
  });
});

describe('SUPA-001 in a .env that git does not track, without a public prefix', () => {
  const local = (files: Record<string, string>, tracked: Record<string, boolean>) =>
    runRule(supa001, files, {}, tracked).findings;
  const env = { '.env': `SUPABASE_SERVICE_ROLE_KEY=${SERVICE_JWT}` };

  it('is low: the key is where it should be', () => {
    const fs = local(env, { '.env': false });
    expect(fs.map((f) => [f.severity, f.details?.runsIn])).toEqual([['low', 'local-env']]);
  });

  it.each([
    ['versioned', { '.env': true }, undefined],
    ['unknown (no git)', {}, undefined],
  ] as const)(
    'stays critical (the rule severity) when the .env is %s',
    (_name, tracked, severity) => {
      const fs = local(env, tracked);
      expect(fs[0]?.severity).toBe(severity);
      expect(fs[0]?.details?.runsIn).toBe('server');
    },
  );

  it('stays critical with a public prefix, because the build publishes it', () => {
    const fs = local(
      { '.env': `VITE_SUPABASE_SERVICE_ROLE_KEY=${SERVICE_JWT}` },
      { '.env': false },
    );
    expect(fs.map((f) => [f.severity, f.details?.runsIn])).toEqual([[undefined, 'public-env']]);
  });

  it('only applies to .env files', () => {
    const fs = local(
      { 'server/admin.ts': `const k = '${SERVICE_JWT}';` },
      { 'server/admin.ts': false },
    );
    expect(fs[0]?.severity).toBeUndefined();
  });

  it('says so, without asking to rotate the key', () => {
    const fs = local(env, { '.env': false });
    const t = supa001.text.en;
    const explain = typeof t.explain === 'function' ? t.explain(fs) : t.explain;
    expect(explain).toContain('.env: the key is where it should be');
    expect(explain).toContain('Make sure it is never committed');
    expect(t.fix(fs)).not.toMatch(/Rotate/);
    expect(t.fixPrompt(fs)).not.toMatch(/rotate/i);
    expect(explain).not.toContain('only exists on your computer (it is not in git), so the key');
    expect(t.fixPrompt(fs)).not.toContain(SERVICE_JWT);
  });

  it('still asks to rotate when other findings are exposed', () => {
    const fs = runRule(
      supa001,
      { ...env, 'src/a.ts': `const k = '${SERVICE_JWT}';` },
      {},
      { '.env': false, 'src/a.ts': true },
    ).findings;
    expect(supa001.text.en.fix(fs)).toMatch(/^1\. Rotate/);
    expect(supa001.text.en.fix(fs)).toContain('Keep the key in .env');
  });
});
