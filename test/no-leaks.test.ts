import { afterEach, describe, expect, it } from 'vitest';
import { rules } from '../src/rules/index.js';
import { FORMATS, run } from '../src/run.js';
import { realisticValue } from './helpers/realistic.js';
import { makeProject } from './helpers/tmp-project.js';

/**
 * The product's main promise: no output ever contains a full secret. Each case puts what a rule
 * reports on the same line as other secrets, which that rule knows nothing about.
 * Every value is generated at run time, so none is written in the repository.
 */
const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
const KEY = `sk-ant-api03-${realisticValue(95)}`;
const DB_PASSWORD = realisticValue(16, 3);
const SERVICE_ROLE = [
  b64({ alg: 'HS256', typ: 'JWT' }),
  b64({ iss: 'supabase', ref: 'abcdefghijklmnopqrst', role: 'service_role', iat: 1, exp: 2 }),
  realisticValue(43, 9),
].join('.');
const APP_SECRET = realisticValue(20, 21);
const KEY_BODY = realisticValue(64, 13);
/** Secrets that no rule recognizes: they can only be hidden by hiding everything unknown. */
const UNKNOWN = realisticValue(24, 11);
const WORD = 'hunter2-Correct.Horse';

const DB_URL = `postgres://admin:${DB_PASSWORD}@db.acme-prod.com/app`;
const PEM = `-----BEGIN PRIVATE KEY-----\\n${KEY_BODY}\\n-----END PRIVATE KEY-----`;
const SECRETS = [KEY, DB_PASSWORD, SERVICE_ROLE, APP_SECRET, KEY_BODY, UNKNOWN, WORD];

/** What makes each rule report something, as a JavaScript expression or an SQL statement. */
const TRIGGERS: Record<string, { file: string; code: string }> = {
  'SECRET-001': { file: 'src/a.ts', code: `"${KEY}"` },
  'SECRET-002': { file: 'server/a.ts', code: `{ JWT_SECRET: "${APP_SECRET}" }` },
  'SECRET-003': { file: 'server/a.ts', code: `"${DB_URL}"` },
  'SECRET-004': { file: 'server/a.ts', code: `"${PEM}"` },
  'SUPA-001': { file: 'src/a.ts', code: `"${SERVICE_ROLE}"` },
  'SUPA-002': {
    file: 'supabase/migrations/20240101000000_init.sql',
    code: 'create table todos (id uuid);',
  },
};

/** Other secrets on the same line: before, after, in a condition, as a key and in a comment. */
const LINES: Record<string, (code: string) => string> = {
  before: (c) => `const c = ["${UNKNOWN}", "${WORD}", "${DB_URL}", ${c}];`,
  after: (c) => `const c = [${c}, "${UNKNOWN}", '${WORD}', "${DB_URL}", "${KEY}"];`,
  ternary: (c) => `const c = prod ? "${WORD}" : ${c};`,
  'object key': (c) => `const c = { "${UNKNOWN}": ${c} };`,
  'unquoted key': (c) => `const c = { ${UNKNOWN}: ${c} };`,
  comment: (c) => `const c = ${c}; // old: ${WORD} ${UNKNOWN}`,
};
const SQL_LINES: Record<string, (code: string) => string> = {
  before: (c) => `select set_config('app.key', '${UNKNOWN}', false); ${c}`,
  after: (c) => `${c} select set_config('app.key', '${WORD}', false); -- ${UNKNOWN}`,
};

/** SUPA-002 only applies when the browser uses Supabase. */
const SUPABASE_CLIENT = {
  'src/lib/supabase.ts':
    "import { createClient } from '@supabase/supabase-js';\n" +
    'export const supabase = createClient(import.meta.env.VITE_SUPABASE_URL, import.meta.env.VITE_SUPABASE_ANON_KEY);',
};

let cleanup = () => {};
afterEach(() => cleanup());

/** Every output format of the CLI; the JSON is also decoded, in case escaping hid something. */
async function outputs(files: Record<string, string>): Promise<Record<string, string>> {
  const p = makeProject(files);
  cleanup = p.cleanup;
  const out: Record<string, string> = {};
  for (const format of FORMATS) {
    let text = '';
    await run([p.root, '--format', format], {
      stdout: (t) => (text += t),
      stderr: (t) => (text += t),
      width: 10_000,
    });
    out[format] = text;
  }
  return out;
}

/** Names the leaked secrets by position, so a failing test does not print them. */
const leaked = (text: string) => SECRETS.flatMap((s, i) => (text.includes(s) ? [i] : []));

describe('no output contains a full secret', () => {
  it('covers every rule', () => {
    expect(Object.keys(TRIGGERS).sort()).toEqual(rules.map((r) => r.id).sort());
  });

  for (const [id, { file, code }] of Object.entries(TRIGGERS)) {
    for (const [place, line] of Object.entries(file.endsWith('.sql') ? SQL_LINES : LINES)) {
      it(`${id}, with other secrets on the line (${place})`, async () => {
        const out = await outputs({ ...SUPABASE_CLIENT, [file]: `${line(code)}\n` });
        const json = JSON.parse(out.json!) as {
          findings: { ruleId: string }[];
          issues: { ruleId: string; fixPrompt: string }[];
        };
        // The rule did report it: otherwise there would be nothing to check.
        expect(json.findings.map((f) => f.ruleId)).toContain(id);
        expect(json.issues.find((i) => i.ruleId === id)?.fixPrompt).toBeTruthy();
        for (const format of FORMATS) expect([format, leaked(out[format]!)]).toEqual([format, []]);
      });
    }
  }

  it('SUPA-001, when the code reads a public variable instead of the key', async () => {
    const read = 'import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY';
    const out = await outputs({
      'src/a.ts': `f("${WORD}", ${read}, "${UNKNOWN}", "${DB_URL}");\n`,
    });
    expect(out.json).toContain('SUPA-001');
    for (const format of FORMATS) expect([format, leaked(out[format]!)]).toEqual([format, []]);
  });

  it('SECRET-003, when the user of the URL is a secret too', async () => {
    const out = await outputs({
      'server/a.ts': `f("postgres://${UNKNOWN}:${DB_PASSWORD}@db.acme-prod.com/app");\n`,
    });
    expect(out.json).toContain('SECRET-003');
    for (const format of FORMATS) expect([format, leaked(out[format]!)]).toEqual([format, []]);
  });

  it('SECRET-001, when the key is the password of a user:password pair', async () => {
    const out = await outputs({ 'deploy.sh': `curl -u ${UNKNOWN}:${KEY} https://acme.com\n` });
    expect(out.json).toContain('SECRET-001');
    for (const format of FORMATS) expect([format, leaked(out[format]!)]).toEqual([format, []]);
  });

  it('an unquoted line of a config file', async () => {
    const out = await outputs({
      'deploy.sh': `PGPASSWORD=${WORD} TOKEN=${UNKNOWN} API_KEY=${KEY} run ${DB_URL} ${UNKNOWN}\n`,
    });
    expect(out.json).toContain('SECRET-001');
    expect(out.json).toContain('SECRET-003');
    for (const format of FORMATS) expect([format, leaked(out[format]!)]).toEqual([format, []]);
  });
});
