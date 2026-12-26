import { readFileSync } from 'node:fs';
import { Validator } from '@cfworker/json-schema';
import { describe, expect, it } from 'vitest';
import { renderSarif, SARIF_SCHEMA } from '../src/reporters/sarif.js';
import type { Report } from '../src/reporters/report.js';
import { EXIT_FINDINGS, run, type Io } from '../src/run.js';
import type { ScanFinding } from '../src/scanner.js';
import type { Severity } from '../src/types.js';

// Official OASIS schema, downloaded once from SARIF_SCHEMA and kept in the repo (tests are offline).
const schema = JSON.parse(readFileSync('test/schemas/sarif-schema-2.1.0.json', 'utf8'));
const validator = new Validator(schema, '4', false);

function expectValidSarif(text: string) {
  const result = validator.validate(JSON.parse(text));
  expect(result.errors.map((e) => `${e.instanceLocation}: ${e.error}`)).toEqual([]);
  expect(result.valid).toBe(true);
}

const VULNERABLE = 'test/fixtures/vulnerable-vite-supabase';

async function sarifOf(args: string[]) {
  const out: string[] = [];
  const io: Io = { stdout: (t) => out.push(t), stderr: () => {} };
  const code = await run([...args, '--format', 'sarif'], io);
  return { code, text: out.join(''), sarif: JSON.parse(out.join('')) };
}

describe('SARIF output on the vulnerable fixture', () => {
  it('validates against the official SARIF 2.1.0 schema', async () => {
    const { code, text, sarif } = await sarifOf([VULNERABLE]);
    expect(code).toBe(EXIT_FINDINGS);
    expect(schema.id).toBe(SARIF_SCHEMA);
    expect(sarif.$schema).toBe(SARIF_SCHEMA);
    expect(sarif.version).toBe('2.1.0');
    expectValidSarif(text);
  });

  it('names the tool and links to its page', async () => {
    const { sarif } = await sarifOf([VULNERABLE]);
    expect(sarif.runs[0].tool.driver.name).toBe('supasafe');
    expect(sarif.runs[0].tool.driver.informationUri).toBe('https://github.com/juaanmgg/supasafe');
  });

  it('describes every rule with its id, severity and the fix in help', async () => {
    const { sarif } = await sarifOf([VULNERABLE]);
    const rules = sarif.runs[0].tool.driver.rules;
    expect(rules.map((r: { id: string }) => r.id)).toEqual(['SECRET-001', 'SUPA-001', 'SUPA-002']);
    for (const rule of rules) {
      expect(rule.shortDescription.text).not.toBe('');
      expect(rule.help.text).toMatch(/^1\. /);
      // The Markdown has the same text, with its symbols escaped.
      expect(rule.help.markdown.replace(/\\(?=[^A-Za-z0-9\s])/g, '')).toContain(rule.help.text);
      expect(rule.properties.severity).toMatch(/^(critical|high|medium|low)$/);
    }
    expect(rules[2].defaultConfiguration.level).toBe('error'); // SUPA-002 is high
  });

  it('points each result at its file, line and column', async () => {
    const { sarif } = await sarifOf([VULNERABLE]);
    const locations = sarif.runs[0].results.map(
      (r: {
        ruleId: string;
        locations: {
          physicalLocation: { artifactLocation: { uri: string }; region: { startLine: number } };
        }[];
      }) =>
        `${r.ruleId} ${r.locations[0]!.physicalLocation.artifactLocation.uri}:${r.locations[0]!.physicalLocation.region.startLine}`,
    );
    expect(locations).toEqual([
      'SECRET-001 src/lib/ai.ts:1',
      'SECRET-001 src/lib/claude.ts:2',
      'SUPA-001 src/lib/admin.ts:6',
      'SUPA-001 src/lib/supabase.ts:4',
      'SUPA-002 supabase/migrations/20240101000000_init.sql:13',
    ]);
    for (const r of sarif.runs[0].results) {
      expect(r.locations[0].physicalLocation.artifactLocation.uriBaseId).toBe('%SRCROOT%');
      // SUPA-002 points at a whole line (the create table), the key rules at a column.
      if (r.ruleId !== 'SUPA-002') {
        expect(r.locations[0].physicalLocation.region.startColumn).toBeGreaterThan(0);
      }
    }
  });

  it('writes the rule texts and the fix prompt label', async () => {
    const { sarif } = await sarifOf([VULNERABLE]);
    expect(sarif.runs[0].tool.driver.rules[0].shortDescription.text).toBe(
      'API key written directly in the code',
    );
    expect(sarif.runs[0].tool.driver.rules[0].help.markdown).toContain('Prompt to fix it');
  });
});

/** A report with one finding of each severity, built by hand. */
function reportWith(severities: Severity[]): Report {
  const issues = severities.map((severity, i) => {
    const finding: ScanFinding = {
      ruleId: `TEST-00${i}`,
      file: `src/my folder/ñ ${i}.ts`,
      line: i + 1,
      severity,
      evidence: 'const k = "sk-ant-****…0000";',
      details: { masked: 'sk-ant-****…0000' },
    };
    return {
      ruleId: finding.ruleId,
      severity,
      title: `Title ${i}`,
      explain: 'Explain',
      fix: '1. Fix it.',
      fixPrompt: 'Prompt with ~~~ and ``` inside',
      findings: [finding],
    };
  });
  return {
    root: '/project',
    filesScanned: 4,
    skipped: [],
    notices: [],
    score: 40,
    summary: { critical: 1, high: 1, medium: 1, low: 1 },
    coverage: [{ ruleId: 'SUPA-002', key: 'no-sql-migrations', message: 'RLS not verified' }],
    issues,
  };
}

describe('renderSarif', () => {
  const text = renderSarif(reportWith(['critical', 'high', 'medium', 'low']), 'en');
  const sarif = JSON.parse(text);

  it('maps critical/high to error, medium to warning and low to note', () => {
    expect(sarif.runs[0].results.map((r: { level: string }) => r.level)).toEqual([
      'error',
      'error',
      'warning',
      'note',
    ]);
    expect(
      sarif.runs[0].tool.driver.rules.map(
        (r: { defaultConfiguration: { level: string } }) => r.defaultConfiguration.level,
      ),
    ).toEqual(['error', 'error', 'warning', 'note']);
  });

  it('stays valid with spaces and accents in paths and fences inside the prompt', () => {
    expectValidSarif(text);
    expect(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri).toBe(
      'src/my%20folder/%C3%B1%200.ts',
    );
    expect(sarif.runs[0].tool.driver.rules[0].help.markdown).toContain(
      '~~~~text\nPrompt with ~~~ and ``` inside\n~~~~',
    );
  });

  it('reports what could not be verified as tool notifications', () => {
    expect(sarif.runs[0].invocations[0].toolExecutionNotifications).toEqual([
      {
        level: 'warning',
        message: { text: 'RLS not verified' },
        associatedRule: { id: 'SUPA-002' },
      },
    ]);
  });

  it('adds the ready-to-run check as Markdown, and stays valid', () => {
    const report = {
      ...reportWith(['high']),
      coverage: [
        {
          ruleId: 'SUPA-002',
          key: 'tables-outside-migrations',
          details: { tables: 'orders' },
          message: 'Cannot verify: orders',
          check: 'select 1;',
        },
      ],
    };
    const out = renderSarif(report, 'en');
    expectValidSarif(out);
    expect(JSON.parse(out).runs[0].invocations[0].toolExecutionNotifications).toEqual([
      {
        level: 'warning',
        message: {
          text: 'Cannot verify: orders',
          markdown: 'Cannot verify: orders\n\n~~~sql\nselect 1;\n~~~',
        },
        associatedRule: { id: 'SUPA-002' },
      },
    ]);
  });

  it('is valid with no findings at all', () => {
    const empty = { ...reportWith([]), coverage: [] };
    const out = renderSarif(empty, 'en');
    expectValidSarif(out);
    expect(JSON.parse(out).runs[0].results).toEqual([]);
  });
});
