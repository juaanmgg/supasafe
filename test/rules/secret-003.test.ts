import { describe, expect, it } from 'vitest';
import { secret003 } from '../../src/rules/secrets/secret-003-database-urls.js';
import { scan } from '../../src/scanner.js';
import { realisticValue } from '../helpers/realistic.js';
import { runRule } from '../helpers/source.js';

const PW = 'FAKE-TEST-pw-0000000000';
const SUPA_HOST = 'db.faketestrefabcdefghi.supabase.co'; // 20-letter project ref
const POOLER = 'aws-0-eu-central-1.pooler.supabase.com';

const findings = (files: Record<string, string>, tracked: Record<string, boolean> = {}) =>
  runRule(secret003, files, {}, tracked).findings;
const one = (path: string, code: string) => {
  const res = findings({ [path]: code });
  expect(res).toHaveLength(1);
  return res[0]!;
};

describe('SECRET-003 positives', () => {
  it.each([
    ['postgres', `DATABASE_URL=postgres://postgres:${PW}@${SUPA_HOST}:5432/postgres`],
    ['postgresql', `const url = "postgresql://postgres:${PW}@${SUPA_HOST}:5432/postgres";`],
    [
      'Supabase pooler',
      `DATABASE_URL="postgres://postgres.faketestrefabcdefghi:${PW}@${POOLER}:6543/postgres?pgbouncer=true"`,
    ],
    ['mysql', `const db = mysql.createPool('mysql://app:${PW}@db.prod.fake-test.com:3306/app');`],
    ['mongodb+srv', `MONGO_URI=mongodb+srv://app:${PW}@cluster0.fake-test.mongodb.net/app`],
    ['mongodb', `uri = "mongodb://app:${PW}@mongo1.fake-test.com:27017,mongo2.fake-test.com/app"`],
    ['percent-encoded password', `DATABASE_URL=postgres://u:p%40ss-FAKE-TEST-0000@${SUPA_HOST}/db`],
  ])('detects a %s URL with a password', (_name, line) => {
    const f = one('server/db.ts', line);
    expect(f.severity).toBeUndefined(); // critical, the rule severity
    expect(f.line).toBe(1);
  });

  it('records the scheme, host and a masked password', () => {
    const f = one('.env', `DATABASE_URL=postgres://postgres:${PW}@${SUPA_HOST}:5432/postgres`);
    expect(f.details).toMatchObject({
      scheme: 'postgres',
      host: SUPA_HOST,
      runsIn: 'server',
      supabase: 'true',
    });
    expect(f.details?.masked).not.toContain(PW);
  });

  it('treats backend/ as server code', () => {
    expect(
      one('backend/run-migrations.mjs', `const u = "postgres://u:${PW}@${SUPA_HOST}/db";`).details
        ?.runsIn,
    ).toBe('server');
  });

  it('marks browser code and public env vars', () => {
    expect(
      one('src/lib/db.ts', `const u = "postgres://u:${PW}@${SUPA_HOST}/db";`).details?.runsIn,
    ).toBe('browser');
    expect(
      one('.env', `VITE_DATABASE_URL=postgres://u:${PW}@${SUPA_HOST}/db`).details?.runsIn,
    ).toBe('public-env');
  });

  it('reads gitignored .env files only for public-prefixed variables', () => {
    const res = runRule(
      secret003,
      {},
      {
        '.env': `VITE_DATABASE_URL=postgres://u:${PW}@${SUPA_HOST}/db\nDATABASE_URL=postgres://u:${PW}@${SUPA_HOST}/db`,
      },
    ).findings;
    expect(res.map((f) => [f.line, f.details?.runsIn, f.details?.gitignored])).toEqual([
      [1, 'public-env', 'true'],
    ]);
  });
});

describe('SECRET-003 severity', () => {
  it.each([
    ['localhost', 'localhost:5432'],
    ['127.0.0.1', '127.0.0.1'],
    ['docker-compose service', 'db:5432'],
    ['host.docker.internal', 'host.docker.internal'],
    ['*.local', 'pg.local'],
  ])('is low for %s', (_name, host) => {
    expect(
      one('docker-compose.yml', `DATABASE_URL: postgres://postgres:${PW}@${host}/app`).severity,
    ).toBe('low');
  });

  it.each(['test/db.test.ts', 'fixtures/db.ts'])('is medium in tests and fixtures: %s', (path) => {
    expect(one(path, `postgres://u:${PW}@${SUPA_HOST}/db`).severity).toBe('medium');
  });

  it.each(['docs/SETUP.md', 'README.md'])(
    'is critical in docs when the host is a real Supabase project: %s',
    (path) => {
      const f = one(path, `postgres://postgres:${PW}@${SUPA_HOST}:5432/postgres`);
      expect(f.severity).toBeUndefined(); // critical, the rule severity
      expect(f.details?.realInDocs).toBe('true');
      const pooler = one(
        path,
        `postgres://postgres.faketestrefabcdefghi:${PW}@${POOLER}:6543/postgres`,
      );
      expect(pooler.severity).toBeUndefined();
    },
  );

  it('is medium in docs for another host when the password looks like an example', () => {
    for (const pw of [PW, 'mypassword1', 'postgres', 'S3cret-demo-1']) {
      expect(one('README.md', `mysql://app:${pw}@db.prod.fake-test.com/app`).severity).toBe(
        'medium',
      );
    }
  });

  it('is critical in docs for another host when the password looks real', () => {
    const f = one('README.md', `mysql://app:${realisticValue(24)}@db.prod.fake-test.com/app`);
    expect(f.severity).toBeUndefined();
    expect(f.details?.realInDocs).toBe('true');
  });

  it('a pooler URL whose user is not postgres.<ref> is not treated as a real project in docs', () => {
    expect(one('README.md', `postgres://app:${PW}@${POOLER}:6543/postgres`).severity).toBe(
      'medium',
    );
  });

  it('explains a real-looking value in docs', () => {
    const fs = findings({
      'README.md': `postgres://postgres:${PW}@${SUPA_HOST}/postgres`,
      'test/db.test.ts': `postgres://u:${PW}@${SUPA_HOST}/db`,
    });
    const explain = secret003.text.en.explain;
    const text = typeof explain === 'function' ? explain(fs) : explain;
    expect(text).toContain(
      'README.md: this is documentation, but the value does not look like an example',
    );
    expect(text).toMatch(/test\/db\.test\.ts: (It looks like an example|Parece un ejemplo)/);
    expect(text).not.toMatch(/README\.md(, [^:]+)?: (It looks like an example|Parece un ejemplo)/);
  });

  it('stays low (not medium) for a local host in tests', () => {
    expect(one('test/db.test.ts', `postgres://u:${PW}@localhost/db`).severity).toBe('low');
  });
});

describe('SECRET-003 negatives', () => {
  it.each([
    ['[YOUR-PASSWORD]', `postgresql://postgres:[YOUR-PASSWORD]@${SUPA_HOST}:5432/postgres`],
    ['<password>', `postgres://postgres:<password>@${SUPA_HOST}/postgres`],
    ['{password}', `f"postgresql://{user}:{password}@{host}/db"`],
    ['${DB_PASSWORD}', `postgres://\${DB_USER}:\${DB_PASSWORD}@\${DB_HOST}:5432/app`],
    ['$PGPASSWORD', `psql postgres://app:$PGPASSWORD@${SUPA_HOST}/db`],
    ['%s', `"postgres://%s:%s@%s/%s" % (user, pw, host, db)`],
    ['the word password', `postgres://user:password@${SUPA_HOST}/db`],
    ['your-password', `mysql://root:your-password@${SUPA_HOST}/db`],
    ['asterisks', `postgres://postgres:********@${SUPA_HOST}/db`],
    ['placeholder host', `postgres://postgres:${PW}@host:5432/db`],
    ['example.com host', `postgres://postgres:${PW}@db.example.com/db`],
    [
      'project ref placeholder host',
      `postgres://postgres:${PW}@db.[YOUR-PROJECT-REF].supabase.co/db`,
    ],
    ['no password', `postgres://postgres@${SUPA_HOST}:5432/db`],
    ['no credentials', `postgres://${SUPA_HOST}:5432/db`],
    ['host:port/path that only looks like user:password', `postgres://localhost:5432/db@v2`],
    ['env reference', 'const url = process.env.DATABASE_URL;'],
    ['a parser regex', 'const re = /postgres:\\/\\/(.*):(.*)@(.*)\\/(.*)/;'],
    ['another scheme', `redis://default:${PW}@${SUPA_HOST}:6379`],
    ['Spanish placeholder', `postgresql://postgres:TU_CONTRASEÑA@${SUPA_HOST}:5432/postgres`],
    ['Portuguese placeholder', `postgresql://postgres:SUA_SENHA@${SUPA_HOST}:5432/postgres`],
    [
      'Portuguese placeholder host',
      `postgresql://postgres:${PW}@db.SEU_PROJETO.supabase.co/postgres`,
    ],
    ['upper-case placeholder host', `postgresql://postgres:${PW}@DB_HOST/postgres`],
    ['made-up Supabase host', `postgres://u:${PW}@production.supabase.co/postgres`],
    ['made-up Supabase ref', `postgres://u:${PW}@db.curto.supabase.co/postgres`],
    ['made-up pooler host', `postgres://u.ref:${PW}@aws.pooler.supabase.com/postgres`],
    ['one-character password', `postgres://postgres:x@${SUPA_HOST}/postgres`],
  ])('ignores %s', (_name, line) => {
    expect(findings({ 'server/db.ts': line })).toEqual([]);
  });

  it('ignores lockfiles', () => {
    expect(findings({ 'package-lock.json': `"x": "postgres://u:${PW}@${SUPA_HOST}/db"` })).toEqual(
      [],
    );
  });

  it('ignores a server file or .env that git does not track (it is where it should be)', () => {
    const url = `DATABASE_URL=postgres://u:${PW}@${SUPA_HOST}/db`;
    expect(
      findings({ '.env': url, 'server/db.ts': url }, { '.env': false, 'server/db.ts': false }),
    ).toEqual([]);
  });

  it('still reports untracked browser code and public variables (they ship in the website)', () => {
    const res = findings(
      {
        '.env': `VITE_DATABASE_URL=postgres://u:${PW}@${SUPA_HOST}/db`,
        'src/db.ts': `const u = "postgres://u:${PW}@${SUPA_HOST}/db";`,
      },
      { '.env': false, 'src/db.ts': false },
    );
    expect(res.map((f) => f.details?.runsIn).sort()).toEqual(['browser', 'public-env']);
  });

  it('reports versioned files', () => {
    const url = `DATABASE_URL=postgres://u:${PW}@${SUPA_HOST}/db`;
    expect(findings({ '.env': url }, { '.env': true })[0]?.details?.git).toBe('tracked');
  });
});

describe('SECRET-003 passwords that are not percent-encoded', () => {
  const HOST = 'db.prod.fake-test.com';
  it.each(['a@b1#c', 'abc@def/gh', 'abc@def:9x', 'abc@def?gh', 'a@b@c-FAKE'])(
    'reads the whole password and the real host (%s)',
    (pw) => {
      const f = one('.env', `DATABASE_URL=postgres://app:${pw}@${HOST}:5432/app`);
      expect(f.details?.host).toBe(HOST);
      expect(f.severity).toBeUndefined(); // critical: it does not point to this computer
      expect(f.evidence).toBe(`DATABASE_URL=postgres://…:****@${HOST}…`);
    },
  );

  it.each([
    ['localhost:5432/app,admin@company.com', 'low'],
    ['localhost/app;user@company.com', 'low'],
    [`${HOST}/appADMIN_EMAIL=me@company.com`, undefined],
  ])('keeps the first host when it looks like one, but does not show it (%s)', (rest, severity) => {
    const f = one('.env', `DB=postgres://app:${PW}@${rest}`);
    expect(f.severity).toBe(severity);
    expect(f.details?.host).toBe('…');
  });

  it.each(['abc@de"f', 'abc@de<f', 'abc@de://f', 'abc@de\\nf', 'abc@de?f=g'])(
    'never shows a piece of the password as the host (%s)',
    (pw) => {
      for (const host of [HOST, 'DB.Prod.com', '${DB_HOST}', '[::1]']) {
        const res = findings({ '.env': `DB=postgres://app:${pw}@${host}/x` });
        expect(JSON.stringify(res)).not.toMatch(/@de|"de"/);
      }
    },
  );

  // An email or another URL later on the line is not the host, and must not change the finding.
  it.each([
    ['{"db":"postgres://app:Fk7x@db/app","email":"me@acme.com"}', 'low'],
    ['DB=postgres://app:Fk7x@db/app?owner=me@acme.com', 'low'],
    ['x: postgres://app:Fk7x@db/app#me@acme.com', 'low'],
    ['x: postgres://app:Fk7x@api/app|me@acme.com', 'low'],
    ['x: mysql://app:Fk7x@postgres/example@corp.io', 'low'],
    [
      "const u=`postgres://app:Fk7x@db.acme-prod.com:${PORT}/app`,mail='example@acme.com'",
      undefined,
    ],
    ['{"db":"postgres://app:Fk7x@db","note":"your-app","email":"me@acme.com"}', 'low'],
  ])('keeps the finding with an email on the line (%s)', (line, severity) => {
    const f = one('src/a.ts', line);
    expect(f.severity).toBe(severity);
    expect(JSON.stringify(f)).not.toContain('Fk7x');
    expect(f.details?.host).not.toBe('acme.com');
  });

  it.each([
    '{"db":"postgres://app:Fk7x@HOST/app","email":"me@acme.com"}',
    "const u=`postgres://app:Fk7x@${HOST}/app`,mail='me@acme.com'",
  ])('still ignores a placeholder host with an email on the line (%s)', (line) => {
    expect(findings({ 'src/a.ts': line })).toHaveLength(0);
  });

  it('reads two URLs on a line separately', () => {
    const res = findings({
      'c.json': '{"a":"mysql://a:Fk7x@db/x","b":"mysql://b:Zz9w@db2.acme-prod.com/y"}',
    });
    expect(res.map((f) => [f.severity, f.details?.host])).toEqual([
      ['low', 'db'],
      [undefined, 'db2.acme-prod.com'],
    ]);
    expect(JSON.stringify(res)).not.toMatch(/Fk7x|Zz9w/);
  });

  it('does not take an "@" of the query or of the next URL for the end of the password', () => {
    const query = one('.env', `DB=postgres://app:${PW}@${HOST}/app?user=me@other.com`);
    expect(query.details?.host).toBe('…');
    const two = findings({
      '.env': `A=mysql://a:${PW}@${HOST}/x,mysql://b:${PW}@db2.fake-test.com/y`,
    });
    expect(two.map((f) => f.details?.host)).toEqual([HOST, 'db2.fake-test.com']);
  });
});

describe('SECRET-003 never shows the password', () => {
  const files = {
    '.env': `DATABASE_URL=postgres://postgres:${PW}@${SUPA_HOST}:5432/postgres # pw ${PW}`,
    'src/db.ts': `const u = "mysql://root:${PW}@db.prod.fake-test.com/app";`,
    'docker-compose.yml': 'DATABASE_URL: postgres://postgres:pw1@localhost/app',
  };
  const res = findings(files);

  it('masks it in evidence and details, also when repeated on the line', () => {
    expect(res).toHaveLength(3);
    for (const f of res) {
      expect(f.evidence).not.toContain(PW);
      expect(JSON.stringify(f.details)).not.toContain(PW);
    }
    expect(res.find((f) => f.file === 'docker-compose.yml')?.evidence).not.toContain(':pw1@');
  });

  it('keeps it out of every text', () => {
    const t = secret003.text.en;
    const text = [
      typeof t.explain === 'function' ? t.explain(res) : t.explain,
      t.fix(res),
      t.fixPrompt(res),
    ].join('\n');
    expect(text).not.toContain(PW);
  });
});

describe('SECRET-003 texts', () => {
  it('the fix starts by resetting the password in Supabase', () => {
    const fs = findings({ 'server/db.ts': `postgres://u:${PW}@${SUPA_HOST}/db` });
    const fix = secret003.text.en.fix(fs);
    expect(fix).toMatch(/^1\. Reset/);
    expect(fix).toContain('Project Settings → Database → Reset database password');
    expect(secret003.text.en.fixPrompt(fs)).toContain('Reset database password');
  });

  it('explains browser, public variables and local hosts', () => {
    const fs = findings({
      'src/db.ts': `const u = "postgres://u:${PW}@${SUPA_HOST}/db";`,
      '.env': `VITE_DATABASE_URL=postgres://u:${PW}@${SUPA_HOST}/db`,
      'docker-compose.yml': `DATABASE_URL: postgres://u:${PW}@db/app`,
    });
    const explain = secret003.text.en.explain;
    const text = typeof explain === 'function' ? explain(fs) : explain;
    expect(text).toContain('src/db.ts: this code runs in the browser');
    expect(text).toContain('.env: the URL is in a variable with a public prefix');
    expect(text).toContain('docker-compose.yml: it points to your own machine');
    expect(secret003.text.en.fix(fs)).toContain('never connect to the database from the browser');
  });

  it('only asks to reset the password conditionally when every URL is local', () => {
    const fs = findings({ 'docker-compose.yml': `DATABASE_URL: postgres://u:${PW}@db/app` });
    expect(secret003.text.en.fix(fs)).toMatch(
      /^1\. If this password is also used for a real database/,
    );
  });
});

describe('SECRET-003 on the fixtures', () => {
  it('finds nothing in the clean and vulnerable fixtures', async () => {
    for (const dir of [
      'test/fixtures/clean-vite-supabase',
      'test/fixtures/vulnerable-vite-supabase',
    ]) {
      expect((await scan(dir, [secret003])).findings).toEqual([]);
    }
  });
});
