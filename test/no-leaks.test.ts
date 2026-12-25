import { afterEach, describe, expect, it, vi } from 'vitest';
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

/** A password that is not URL-encoded, so the URL can be read in more than one way. */
const ODD_PASSWORD = `abc@${realisticValue(18, 29).toLowerCase()}#x9`;
const GITHUB = `ghp_${realisticValue(36, 31)}`;
/** Letters and two digits, as people choose them: glued to a name, it still looks like one. */
const HUMAN = 'Sunflower42Garden';
const PHRASE = 'correct-horse-battery-staple';

const DB_URL = `postgres://admin:${DB_PASSWORD}@db.acme-prod.com/app`;
const PEM = `-----BEGIN PRIVATE KEY-----\\n${KEY_BODY}\\n-----END PRIVATE KEY-----`;
const SECRETS = [
  KEY,
  DB_PASSWORD,
  SERVICE_ROLE,
  APP_SECRET,
  KEY_BODY,
  UNKNOWN,
  WORD,
  ODD_PASSWORD,
  // The part between the two symbols, which could be taken for the host.
  ODD_PASSWORD.slice(4, -3),
  GITHUB,
  PHRASE,
  HUMAN,
];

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
  let text = '';
  const write = (t: unknown) => {
    text += String(t);
    return true;
  };
  // Also what is printed without going through the reporters, such as a forgotten console.log.
  const direct = [
    ...(['log', 'info', 'warn', 'error', 'debug'] as const).map((m) =>
      vi.spyOn(console, m).mockImplementation((...args) => void args.forEach(write)),
    ),
    vi.spyOn(process.stdout, 'write').mockImplementation(write),
    vi.spyOn(process.stderr, 'write').mockImplementation(write),
  ];
  try {
    for (const format of FORMATS) {
      text = '';
      await run([p.root, '--format', format], { stdout: write, stderr: write, width: 10_000 });
      out[format] = text;
    }
  } finally {
    for (const spy of direct) spy.mockRestore();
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

  const one: [string, string, string, string][] = [
    [
      'SECRET-002',
      'two .env lines joined, known key',
      '.env',
      `API_KEY=${KEY}JWT_SECRET="${APP_SECRET}"`,
    ],
    [
      'SECRET-002',
      'two .env lines joined, GitHub',
      '.env',
      `TOKEN=${GITHUB}JWT_SECRET="${APP_SECRET}"`,
    ],
    [
      'SECRET-002',
      'two .env lines joined, unknown',
      '.env',
      `KEY=${UNKNOWN}JWT_SECRET="${APP_SECRET}"`,
    ],
    [
      'SECRET-001',
      'a chosen password joined',
      '.env',
      `ADMIN_PASSWORD=${HUMAN}OPENAI_API_KEY="${KEY}"`,
    ],
    [
      'SECRET-002',
      'a chosen password with a comma, joined',
      '.env',
      `ADMIN_PASSWORD=Fake77,${PHRASE}_JWT_SECRET="${APP_SECRET}"`,
    ],
    [
      'SECRET-002',
      'a chosen password joined',
      '.env',
      `ADMIN_PASSWORD=${HUMAN}JWT_SECRET="${APP_SECRET}"`,
    ],
    [
      'SECRET-002',
      'a chosen password joined, YAML',
      'a.yml',
      `pass: ${HUMAN}JWT_SECRET: "${APP_SECRET}"`,
    ],
    [
      'SECRET-002',
      'a secret glued to the name',
      'server/a.ts',
      `x.jwt_secret_${UNKNOWN} = "${APP_SECRET}";`,
    ],
    [
      'SECRET-003',
      '"@" and "#" in the password',
      '.env',
      `DB=postgres://u:${ODD_PASSWORD}@db.acme-prod.com/x`,
    ],
    ['SECRET-001', 'a passphrase as a key', 'src/a.ts', `const c = { "${PHRASE}": "${KEY}" };`],
    ['SECRET-001', 'a passphrase as a user', 'deploy.sh', `curl -u ${PHRASE}:"${KEY}"`],
    ['SECRET-001', 'a key in the file name', `src/${GITHUB}.ts`, `const k = "${KEY}";`],
    [
      'SUPA-002',
      'a key as a table',
      'supabase/migrations/1.sql',
      `create table "${GITHUB}" (id uuid);`,
    ],
  ];
  for (const [id, name, file, line] of one) {
    it(`${id}, ${name}`, async () => {
      const out = await outputs({ ...SUPABASE_CLIENT, [file]: `${line}\n` });
      expect(out.json).toContain(id);
      for (const format of FORMATS) expect([format, leaked(out[format]!)]).toEqual([format, []]);
    });
  }

  /** Lines made of random pieces, separators and order. Seeded, so a failure can be repeated. */
  it('random lines that mix every kind of secret', async () => {
    let x = 20261225;
    const pick = <T>(items: readonly T[]): T => {
      x = (x * 1103515245 + 12345) % 2147483648;
      return items[Math.floor(x / 65536) % items.length]!; // the low bits repeat too soon
    };
    const names = ['API_KEY', 'JWT_SECRET', 'adminPassword', 'x-api-key', 'DATABASE_URL'];
    const values = [HUMAN, KEY, GITHUB, SERVICE_ROLE, APP_SECRET, UNKNOWN, WORD, DB_URL, PEM];
    values.push(`mysql://root:${ODD_PASSWORD}@db.acme-prod.com/x`);
    const shapes: ((n: string, v: string) => string)[] = [
      (n, v) => `${n}=${v}`,
      (n, v) => `${n}="${v}"`,
      (n, v) => `"${n}": '${v}'`,
      (n, v) => `process.env.${n} || "${v}"`,
      (_n, v) => `f("${v}")`,
      (_n, v) => `{ "${v}": 1 }`,
      (_n, v) => `# ${v}`,
      () => 'import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY',
    ];
    const separators = ['', ' ', ', ', '; ', ' ? ', ' : ', ' // '];
    const files: Record<string, string> = { ...SUPABASE_CLIENT };
    for (const file of [
      '.env',
      'src/a.ts',
      'server/b.ts',
      'deploy.sh',
      'config.yml',
      'README.md',
    ]) {
      const lines = Array.from({ length: 150 }, () =>
        Array.from(
          { length: pick([1, 2, 3, 4]) },
          () => pick(shapes)(pick(names), pick(values)) + pick(separators),
        ).join(''),
      );
      files[file] = lines.join('\n');
    }
    const out = await outputs(files);
    const found = JSON.parse(out.json!) as { findings: { ruleId: string }[] };
    expect(new Set(found.findings.map((f) => f.ruleId)).size).toBe(5);
    for (const format of FORMATS) expect([format, leaked(out[format]!)]).toEqual([format, []]);
  });

  it('takes a short time on a minified line with thousands of keys', async () => {
    const keys = Array.from({ length: 4000 }, (_, i) => `"sk-ant-api03-${'aB3'.repeat(20)}${i}"`);
    const start = performance.now();
    await outputs({ 'src/a.js': keys.join(',') });
    expect(performance.now() - start).toBeLessThan(5000);
  });

  it('takes a short time on a long base64 blob', async () => {
    const start = performance.now();
    await outputs({ 'src/a.js': `const k = "${KEY}"; const map = "${'eyJ'.repeat(300_000)}";` });
    expect(performance.now() - start).toBeLessThan(5000);
  });

  it('keeps a file path that contains the value of a secret', async () => {
    const out = await outputs({ 'acme-shop1/.env': 'JWT_SECRET=acme-shop1' });
    expect(JSON.parse(out.json!).findings[0].file).toBe('acme-shop1/.env');
  });
});
