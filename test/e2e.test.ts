import { readFileSync } from 'node:fs';
import { afterEach, describe, expect, it } from 'vitest';
import { EXIT_FINDINGS, EXIT_OK, run, type Io } from '../src/run.js';
import { rlsCheckSql } from '../src/rules/supabase/rls-check-sql.js';
import { makeProject } from './helpers/tmp-project.js';

const VULNERABLE = 'test/fixtures/vulnerable-vite-supabase';
const CLEAN = 'test/fixtures/clean-vite-supabase';

async function cli(args: string[]) {
  const out: string[] = [];
  const err: string[] = [];
  const io: Io = {
    stdout: (t) => out.push(t),
    stderr: (t) => err.push(t),
    color: false,
    width: 80,
  };
  const code = await run(args, io);
  return { code, out: out.join(''), err: err.join('') };
}

/** Every fake secret literally present in the vulnerable fixture. */
function fixtureSecrets(): string[] {
  const files = ['src/lib/ai.ts', 'src/lib/claude.ts', 'src/lib/supabase.ts'];
  const keyLike = /(?:sk-[A-Za-z0-9_-]{20,}|eyJ[A-Za-z0-9_.-]{40,})/g;
  return files.flatMap((f) => readFileSync(`${VULNERABLE}/${f}`, 'utf8').match(keyLike) ?? []);
}

let cleanup = () => {};
afterEach(() => cleanup());

describe('vulnerable fixture', () => {
  it('reports exactly the expected findings in JSON', async () => {
    const { code, out } = await cli([VULNERABLE, '--json']);
    expect(code).toBe(EXIT_FINDINGS);
    const json = JSON.parse(out);
    expect(json.score).toBe(25);
    expect(json.summary).toEqual({ critical: 4, high: 1, medium: 0, low: 0 });
    expect(json.coverage).toEqual([]);
    expect(
      json.findings.map(
        (f: { ruleId: string; file: string; line: number }) => `${f.ruleId} ${f.file}:${f.line}`,
      ),
    ).toEqual([
      'SECRET-001 src/lib/ai.ts:1',
      'SECRET-001 src/lib/claude.ts:2',
      'SUPA-001 src/lib/admin.ts:6',
      'SUPA-001 src/lib/supabase.ts:4',
      'SUPA-002 supabase/migrations/20240101000000_init.sql:13',
    ]);
    // One issue (and one fix prompt) per rule, listing every location.
    expect(
      json.issues.map((i: { ruleId: string; locations: string[] }) => [i.ruleId, i.locations]),
    ).toEqual([
      ['SECRET-001', ['src/lib/ai.ts:1', 'src/lib/claude.ts:2']],
      ['SUPA-001', ['src/lib/admin.ts:6', 'src/lib/supabase.ts:4']],
      ['SUPA-002', ['supabase/migrations/20240101000000_init.sql:13']],
    ]);
    for (const issue of json.issues) {
      expect(issue.title && issue.explain && issue.fix && issue.fixPrompt).toBeTruthy();
      for (const loc of issue.locations) expect(issue.fixPrompt).toContain(loc);
    }
  });

  it('prints score, explanations and fix prompts in the pretty report', async () => {
    const { code, out } = await cli([VULNERABLE]);
    expect(code).toBe(EXIT_FINDINGS);
    expect(out).toContain('Score 25/100');
    expect(out).toContain('4 critical · 1 high · 0 medium · 0 low');
    expect(out).toContain('src/lib/supabase.ts:4');
    expect(out).toContain("What's wrong");
    expect(out).toContain('Prompt to fix it');
    expect(out).not.toContain('│');
    expect(out.split('Prompt to fix it').length - 1).toBe(3);
  });

  it('speaks Spanish with --lang es', async () => {
    const { out } = await cli([VULNERABLE, '--lang', 'es']);
    expect(out).toContain('Puntuación 25/100');
    expect(out).toContain('4 críticos · 1 alto · 0 medios · 0 bajos');
    expect(out).toContain('Clave de administrador de Supabase');
    expect(out).toContain('Cómo arreglarlo');
  });

  it('never prints a full secret, in pretty or JSON, in any language', async () => {
    const secrets = fixtureSecrets();
    expect(secrets.length).toBe(3);
    for (const args of [
      [],
      ['--json'],
      ['--lang', 'es'],
      ['--json', '--lang', 'es'],
      ['--format', 'sarif'],
      ['--format', 'sarif', '--lang', 'es'],
    ]) {
      const { out } = await cli([VULNERABLE, ...args]);
      for (const s of secrets) expect(out).not.toContain(s);
    }
  });
});

describe('clean fixture', () => {
  it('has no findings, scores 100 and exits 0', async () => {
    const { code, out } = await cli([CLEAN, '--json']);
    expect(code).toBe(EXIT_OK);
    const json = JSON.parse(out);
    expect(json.score).toBe(100);
    expect(json.findings).toEqual([]);
    expect(json.coverage).toEqual([]);
  });

  it('says so in the pretty report', async () => {
    const { out } = await cli([CLEAN]);
    expect(out).toContain('Score 100/100');
    expect(out).toContain('No problems found');
    expect(out).not.toContain('Not verified');
  });
});

describe('per-finding severity (SECRET-002)', () => {
  it('reports weak values as critical, local compose as high, and labels mixed locations', async () => {
    const p = makeProject({
      'src/auth.js': "const JWT_SECRET = process.env.JWT_SECRET || 'changeme';",
      'docker-compose.yml': 'services:\n  api:\n    environment:\n      - JWT_SECRET=changeme',
    });
    cleanup = p.cleanup;

    const json = JSON.parse((await cli([p.root, '--json'])).out);
    expect(json.summary).toEqual({ critical: 1, high: 1, medium: 0, low: 0 });
    expect(
      json.findings.map((f: { file: string; severity: string }) => [f.file, f.severity]),
    ).toEqual([
      ['src/auth.js', 'critical'],
      ['docker-compose.yml', 'high'],
    ]);
    expect(json.issues[0].severity).toBe('critical');
    expect(json.score).toBe(40);

    const { out } = await cli([p.root]);
    expect(out).toContain(' CRITICAL ');
    expect(out).toMatch(/docker-compose\.yml:4 {2}high/);
    expect(out).toContain('If you only use this file locally, the risk is low');
  });
});

describe('Supabase project without migrations', () => {
  it('shows the coverage warning next to a 100/100 score', async () => {
    const p = makeProject({
      'package.json': '{ "dependencies": { "@supabase/supabase-js": "^2.45.0" } }',
      'src/lib/supabase.ts':
        "import { createClient } from '@supabase/supabase-js';\n" +
        'export const supabase = createClient(import.meta.env.VITE_SUPABASE_URL, import.meta.env.VITE_SUPABASE_ANON_KEY);',
    });
    cleanup = p.cleanup;

    const json = JSON.parse((await cli([p.root, '--json'])).out);
    expect(json.score).toBe(100);
    expect(json.coverage).toEqual([
      {
        ruleId: 'SUPA-002',
        key: 'no-sql-migrations',
        message:
          'RLS not verified: no SQL migrations found in supabase/migrations, check the Supabase dashboard',
        check: rlsCheckSql('en'),
      },
    ]);

    const { code, out } = await cli([p.root]);
    expect(code).toBe(EXIT_OK);
    const scoreLine = out.indexOf('Score 100/100');
    const warning = out.indexOf('RLS not verified: no SQL migrations found');
    expect(scoreLine).toBeGreaterThan(-1);
    expect(warning).toBeGreaterThan(scoreLine);
    expect(out.indexOf('Not verified')).toBeLessThan(out.indexOf('No problems found'));
    // The SQL check comes right after the warning, line by line so it can be copied as-is.
    const sql = out.indexOf('Check it yourself (copy and run this, it changes nothing):');
    expect(sql).toBeGreaterThan(warning);
    expect(sql).toBeLessThan(out.indexOf('No problems found'));
    for (const line of rlsCheckSql('en').split('\n')) expect(out).toContain(`      ${line}\n`);
    expect(out.split('select table_name').length).toBe(2);
  });
});

describe('Lovable project with tables created outside the migrations', () => {
  it('lists those tables in the coverage warning, in JSON and in the terminal', async () => {
    const p = makeProject({
      'src/integrations/supabase/client.ts':
        "import { createClient } from '@supabase/supabase-js';\n" +
        'export const supabase = createClient(import.meta.env.VITE_SUPABASE_URL, import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY);',
      'src/integrations/supabase/types.ts':
        'export type Database = {\n  public: {\n    Tables: {\n' +
        '      profiles: {\n        Row: { id: string }\n      }\n' +
        '      payments: {\n        Row: { id: string }\n      }\n' +
        '    }\n    Views: {}\n  }\n}\n',
      'supabase/migrations/20240101000000_init.sql':
        'create table profiles (id uuid);\nalter table profiles enable row level security;',
    });
    cleanup = p.cleanup;

    const json = JSON.parse((await cli([p.root, '--json', '--lang', 'es'])).out);
    expect(json.score).toBe(100);
    expect(json.coverage).toEqual([
      {
        ruleId: 'SUPA-002',
        key: 'tables-outside-migrations',
        details: { tables: 'payments' },
        message:
          'No puedo verificar el RLS de estas tablas porque se crearon fuera de las migraciones ' +
          '(están en src/integrations/supabase/types.ts), revísalas en el panel de Supabase: payments',
        check: rlsCheckSql('es'),
      },
    ]);

    const { code, out } = await cli([p.root]);
    expect(code).toBe(EXIT_OK);
    expect(out.replace(/\s+/g, ' ')).toContain('check them in the Supabase dashboard: payments');
    expect(out).toContain('Check it yourself');
    // A warning is not a finding: the score stays at 100 and the run does not fail.
    expect(out).toContain('Score 100/100');
  });
});
