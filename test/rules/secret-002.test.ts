import { describe, expect, it } from 'vitest';
import {
  isLocalComposeFile,
  pointsOnlyToLocalHosts,
  secret002,
} from '../../src/rules/secrets/secret-002-weak-app-secrets.js';
import { scan } from '../../src/scanner.js';
import { realisticValue } from '../helpers/realistic.js';
import { runRule, source } from '../helpers/source.js';

// Clearly fake long value (40 chars) for the "hardcoded" case.
const LONG_FAKE = 'FAKEFAKE9f8e7d6c5b4a3928170f9e8d7c6b5a49';

const findings = (files: Record<string, string>) => runRule(secret002, files).findings;
const one = (path: string, code: string) => {
  const res = findings({ [path]: code });
  expect(res, `${path}: ${code}`).toHaveLength(1);
  return res[0]!;
};

describe('SECRET-002 positives', () => {
  it.each([
    ['src/auth.ts', "const JWT_SECRET = 'secret';", 'JWT_SECRET', 'weak'],
    [
      'src/auth.js',
      "const secret = process.env.JWT_SECRET || 'supersecretkey';",
      'JWT_SECRET',
      'weak',
    ],
    [
      'src/auth.ts',
      'const s = process.env.SESSION_SECRET ?? "changeme";',
      'SESSION_SECRET',
      'weak',
    ],
    [
      'src/auth.ts',
      "const s = process.env['NEXTAUTH_SECRET'] || 'your-secret-key';",
      'NEXTAUTH_SECRET',
      'weak',
    ],
    ['src/config.ts', "const jwtSecret: string = 'abc123xyz';", 'jwtSecret', 'short'],
    ['src/config.ts', `export default { jwtSecret: '${LONG_FAKE}' };`, 'jwtSecret', 'hardcoded'],
    [
      'src/token.js',
      "const t = jwt.sign({ id: user.id }, 'my-jwt-key', { expiresIn: '1h' });",
      'jwt.sign',
      'short',
    ],
    ['src/token.js', 'jwt.verify(req.headers.authorization, "secret")', 'jwt.sign', 'weak'],
    [
      'src/app.js',
      "app.use(session({ secret: 'keyboard cat', resave: false }));",
      'session secret',
      'weak',
    ],
    ['src/app.js', "app.use(cookieParser('s3cr3tvalue'));", 'session secret', 'short'],
    [
      'myproject/settings.py',
      "SECRET_KEY = 'django-insecure-FAKE0123456789abcdefghijklmnop'",
      'SECRET_KEY',
      'weak',
    ],
    ['app/__init__.py', "app.config['SECRET_KEY'] = 'dev'", 'SECRET_KEY', 'weak'],
    [
      'app/config.py',
      "SECRET_KEY = os.environ.get('SECRET_KEY', 'change-me')",
      'SECRET_KEY',
      'weak',
    ],
    [
      'app/config.py',
      `JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", "${LONG_FAKE}")`,
      'JWT_SECRET_KEY',
      'hardcoded',
    ],
    ['app/config.py', "settings.SECRET_KEY = 'abc123def'", 'settings.SECRET_KEY', 'short'],
    ['main.go', 'var jwtSecret = []byte("my_secret_key")', 'jwtSecret', 'weak'],
    ['config/app.php', "'key' => env('APP_KEY', 'SomeRandomString'),", 'APP_KEY', 'short'],
    ['config/initializers/secret.rb', "SECRET_KEY_BASE = 'abc123'", 'SECRET_KEY_BASE', 'short'],
    ['.env', 'JWT_SECRET=secret', 'JWT_SECRET', 'weak'],
    ['.env.production', `APP_KEY=base64:${LONG_FAKE}`, 'APP_KEY', 'hardcoded'],
    ['docker-compose.yml', '      - JWT_SECRET=changeme', 'JWT_SECRET', 'weak'],
    ['docker-compose.yml', '      SESSION_SECRET: supersecret', 'SESSION_SECRET', 'weak'],
    ['docker-compose.yml', '      JWT_SECRET: ${JWT_SECRET:-changeme}', 'JWT_SECRET', 'weak'],
    [
      'src/main/resources/application.properties',
      'jwt.secret=mySecretKey123',
      'jwt.secret',
      'weak',
    ],
    ['Dockerfile', 'ENV SECRET_KEY=insecure-dev-key', 'SECRET_KEY', 'weak'],
    ['config/default.json', '  "jwtSecret": "secret",', 'jwtSecret', 'weak'],
  ])('%s: %s', (path, code, name, strength) => {
    const f = one(path, code);
    expect(f.details).toMatchObject({ name, strength, kind: 'signing' });
    expect(f.ruleId).toBe('SECRET-002');
  });

  it.each([
    ['scripts/seed.ts', "const ADMIN_PASSWORD = 'admin123';"],
    ['seed.py', 'DEFAULT_ADMIN_PASSWORD = "password"'],
    ['docker-compose.yml', '      - GF_SECURITY_ADMIN_PASSWORD=admin'],
  ])('flags default admin passwords: %s', (path, code) => {
    expect(one(path, code).details?.kind).toBe('password');
  });

  it('flags production sections of Rails-style YAML but not development/test ones', () => {
    const res = findings({
      'config/secrets.yml':
        'development:\n  secret_key_base: abc123\nproduction:\n  secret_key_base: abc123',
    });
    expect(res.map((f) => f.line)).toEqual([4]);
  });

  it('recognizes long example secrets copied from popular docs as weak', () => {
    // The FastAPI JWT tutorial key, assembled at runtime so the literal is not in the repo.
    const fastapiDocsExample = [
      '09d25e094faa6ca2',
      '556c818166b7a956',
      '3b93f7099f6f0f4c',
      'aa6cf63b88e8d3e7',
    ].join('');
    expect(one('app/auth.py', `SECRET_KEY = "${fastapiDocsExample}"`).details?.strength).toBe(
      'weak',
    );
    expect(one('app/auth.py', `SECRET_KEY = "${LONG_FAKE}"`).details?.strength).toBe('hardcoded');
  });

  it('reports the right line and column', () => {
    const f = one('src/auth.ts', "import x from 'y';\n\n  const JWT_SECRET = 'secret';");
    expect(f.line).toBe(3);
    expect(f.column).toBe(9);
  });
});

describe('SECRET-002 negatives', () => {
  it.each([
    ['src/auth.ts', 'const secret = process.env.JWT_SECRET;'],
    [
      'src/auth.ts',
      "const secret = process.env.JWT_SECRET!; if (!secret) throw new Error('JWT_SECRET missing');",
    ],
    ['app/config.py', "SECRET_KEY = os.environ['SECRET_KEY']"],
    ['app/config.py', 'SECRET_KEY = os.getenv("SECRET_KEY")'],
    ['config/app.php', "'key' => env('APP_KEY'),"],
    ['src/auth.ts', "jwt.sign(payload, process.env.JWT_SECRET, { expiresIn: '1h' })"],
    ['src/app.js', 'app.use(session({ secret: process.env.SESSION_SECRET }))'],
    ['.env', 'JWT_SECRET='],
    ['src/config.ts', "const config = { jwtSecret: '' };"],
    ['.env', 'JWT_SECRET=${JWT_SECRET}'],
    ['docker-compose.yml', '      - JWT_SECRET=${JWT_SECRET}'],
    ['config.yml', 'secret_key: "{{ secret_key }}"'],
    ['app.ini', 'secret_key = %(SECRET_KEY)s'],
    ['src/config.ts', "const keys = { jwtSecret: 'JWT_SECRET' }; // env var name"],
    ['src/models.py', "secret_key = 'secret_key'"],
    ['src/auth.ts', "if (JWT_SECRET == 'changeme') throw new Error('Set a real JWT_SECRET');"],
    ['src/auth.ts', "if (JWT_SECRET === 'changeme') throw new Error('Set a real JWT_SECRET');"],
    [
      'src/Settings.tsx',
      "const labels = { secretKey: 'Secret key', adminPassword: 'Admin password' };",
    ],
    ['src/auth.ts', '// const JWT_SECRET = "secret";'],
    ['app/config.py', "# SECRET_KEY = 'dev'"],
    ['src/types.ts', 'interface Env { JWT_SECRET: string; SESSION_SECRET: string }'],
    ['src/env.ts', 'const schema = z.object({ JWT_SECRET: z.string().min(32) });'],
    [
      'config/packages/lexik_jwt_authentication.yaml',
      "secret_key: '%env(resolve:JWT_SECRET_KEY)%'",
    ],
    ['.env', 'JWT_SECRET_KEY=%kernel.project_dir%/config/jwt/private.pem'],
    ['config/jwt.ts', "const JWT_SECRET_KEY = './keys/private.pem';"],
    [
      'config/secrets.yml',
      'development:\n  secret_key_base: abc123\ntest:\n  secret_key_base: def456',
    ],
    // Not the app's own signing secrets: out of scope for this rule.
    ['src/a.ts', "const secret = 'abc';"],
    ['src/a.ts', "const DB_PASSWORD = 'postgres';"],
    ['docker-compose.yml', '      - MYSQL_ROOT_PASSWORD=root'],
    ['src/a.ts', "const PUSHER_APP_KEY = 'abc123';"],
    // Often just the name of a localStorage entry.
    ['src/auth.ts', "const JWT_KEY = 'jwt_token';"],
    ['src/auth.ts', "const SESSION_KEY = 'auth_session';"],
  ])('ignores %s: %s', (path, code) => {
    expect(findings({ [path]: code })).toEqual([]);
  });

  it.each([
    '.env.example',
    '.env.sample',
    '.env.template',
    'docs/setup.txt',
    'locales/en.json',
    'package.json',
    'config/dev.exs',
    'config/environments/development.rb',
    'myapp/settings/local.py',
    'appsettings.Development.json',
    '.env.development',
    '.env.test',
  ])('ignores files that are not app code or config: %s', (path) => {
    expect(findings({ [path]: 'JWT_SECRET=secret\nconst JWT_SECRET = "secret";' })).toEqual([]);
  });
});

// Same kinds of negative controls as the secret-discovery eval of openai/codex-security: env
// references, placeholders, public keys, public identifiers and digests (ideas only, no code).
describe('SECRET-002 negative controls', () => {
  const PEM =
    '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAFAKETESTFAKETESTFAKETESTFAKETESTFAKETEST000=\n-----END PUBLIC KEY-----';
  const HEX64 = '0123456789abcdef'.repeat(4);

  it.each([
    // References to the environment.
    ['src/auth.ts', "const s = process.env['JWT_SECRET'];"],
    ['supabase/functions/a/index.ts', "const s = Deno.env.get('JWT_SECRET');"],
    ['config/initializers/session.rb', "secret = ENV['SECRET_KEY_BASE']"],
    ['config/initializers/session.rb', "secret = ENV.fetch('SECRET_KEY_BASE')"],
    ['main.go', 'secret := os.Getenv("JWT_SECRET")'],
    ['app/config.py', 'SECRET_KEY = os.environ.get("SECRET_KEY")'],
    ['.github/workflows/deploy.yml', '        JWT_SECRET: ${{ secrets.JWT_SECRET }}'],
    // Placeholders: a template value that was never filled in.
    ['.env', 'SESSION_SECRET=<replace-with-secret>'],
    ['src/config.ts', "export const JWT_SECRET = '<your-secret>';"],
    ['config.yml', 'jwt_secret: "<generate with openssl rand -base64 48>"'],
    // Public keys: the public half of a JWT key pair is meant to be shared.
    ['src/auth.ts', `const JWT_PUBLIC_KEY = \`${PEM}\`;`],
    ['config/public.pem', PEM],
    // Public identifiers and token settings that are not secrets.
    ['src/auth.ts', "const JWT_ISSUER = 'delivery-worker';"],
    ['src/auth.ts', "const JWT_AUDIENCE = 'authenticated';"],
    ['src/auth.ts', "const JWT_ALGORITHM = 'HS256';"],
    ['src/auth.ts', "const SESSION_COOKIE_NAME = 'session';"],
    ['src/auth.ts', "const SECRET_KEY_ID = 'key-2024-01';"],
    ['src/constants.py', 'PUBLIC_CLIENT_ID = "delivery-worker"'],
    ['config/service.json', '{"account": {"client_id": "delivery-worker"}}'],
    ['.env', 'SESSION_SECRET_LENGTH=64'],
    // Digests of a secret are not the secret.
    ['src/constants.py', `CONTENT_SHA256 = "${HEX64}"`],
    ['src/auth.ts', `const JWT_SECRET_SHA256 = '${HEX64}';`],
    ['src/auth.ts', `const JWT_SECRET_HASH = '${HEX64}';`],
    [
      'src/seed.ts',
      "const ADMIN_PASSWORD_HASH = '$2b$10$FAKETESTFAKETESTFAKETEOabcdefghijklmnopqrstu';",
    ],
  ])('ignores %s: %s', (path, code) => {
    expect(findings({ [path]: code })).toEqual([]);
  });

  it('still reports "your-..." values, which people do deploy (e.g. Supabase self-hosting docs)', () => {
    expect(findings({ '.env': 'JWT_SECRET=your-super-secret-jwt-token' })).toHaveLength(1);
  });

  it('still reports a secret whose name merely contains a digest word', () => {
    expect(findings({ 'src/auth.ts': "const HASH_JWT_SECRET = 'secret';" })).toHaveLength(1);
  });
});

describe('SECRET-002 in tests and docs', () => {
  it.each([
    ['README.md', 'export JWT_SECRET=secret'],
    ['docs/deploy.md', '    JWT_SECRET: changeme'],
    ['tests/auth.test.ts', "const JWT_SECRET = 'secret';"],
    ['src/auth.test.ts', "const JWT_SECRET = 'secret';"],
    ['src/auth.spec.js', "const SESSION_SECRET = 'keyboard cat';"],
    ['scripts/maintenance/maintenance.unit.mjs', "const JWT_SECRET = 'secret';"],
    ['src/__tests__/auth.ts', "const JWT_SECRET = 'secret';"],
    ['test/fixtures/app.py', "SECRET_KEY = 'secret'"],
    ['tests/test_auth.py', "SECRET_KEY = 'secret'"],
    ['auth_test.go', 'var jwtSecret = []byte("secret")'],
    ['conftest.py', "app.config['SECRET_KEY'] = 'secret'"],
  ])('reports %s as medium instead of ignoring it', (path, code) => {
    expect(one(path, code).severity).toBe('medium');
  });

  it('keeps regular files at their own severity', () => {
    expect(one('src/auth.ts', "const JWT_SECRET = 'secret';").severity).toBe('critical');
  });

  it('still drops obvious placeholders in tests and docs', () => {
    expect(
      findings({
        'README.md': 'JWT_SECRET=your-super-secret-jwt-key\nSESSION_SECRET=<random string>',
        'src/auth.test.ts': "const JWT_SECRET = 'replace-me';",
        'docs/setup.md': 'SECRET_KEY=xxxxxxxxxxxx',
      }),
    ).toEqual([]);
  });

  it('ignores Markdown headings and prose', () => {
    expect(
      findings({
        'README.md':
          '# JWT_SECRET: secret\nSet the JWT secret: generate a long random value.\n| JWT_SECRET | secret |',
      }),
    ).toEqual([]);
  });

  it('the explanation names the test and doc files', () => {
    const fs = findings({
      'README.md': 'JWT_SECRET=secret',
      'src/auth.ts': "const JWT_SECRET = 'secret';",
    });
    const explain = secret002.text.en.explain;
    expect(typeof explain === 'function' && explain(fs)).toContain(
      '\nREADME.md: It looks like an example, but if it is a real key, it is already exposed.',
    );
  });
});

describe('SECRET-002 fallbacks guarded by a startup check', () => {
  it.each([
    [
      'a throw in production',
      'const isProduction = process.env.NODE_ENV === "production";\n' +
        'if (isProduction && !process.env.SESSION_SECRET) {\n' +
        '  throw new Error("SESSION_SECRET must be set in production");\n}\n' +
        'app.use(session({ secret: process.env.SESSION_SECRET || "dev-secret-change-me" }));',
    ],
    [
      'process.exit',
      "if (!process.env['JWT_SECRET']) { console.error('missing'); process.exit(1); }\n" +
        "const s = process.env.JWT_SECRET || 'secret';",
    ],
    [
      'a guard written after the fallback',
      "const s = process.env.JWT_SECRET ?? 'secret';\nif (process.env.JWT_SECRET === undefined) throw new Error('x');",
    ],
    [
      'Python raise',
      "SECRET_KEY = os.getenv('SECRET_KEY', 'changeme')\nif not os.getenv('SECRET_KEY'):\n    raise RuntimeError('SECRET_KEY')",
    ],
  ])('ignores a fallback guarded by %s', (_how, code) => {
    const path = code.includes('os.getenv') ? 'app/settings.py' : 'server/index.ts';
    expect(findings({ [path]: code })).toEqual([]);
  });

  it.each([
    [
      'a check of another variable',
      "if (!process.env.DATABASE_URL) throw new Error('x');\nconst s = process.env.JWT_SECRET || 'secret';",
    ],
    [
      'a check that only logs',
      "if (!process.env.JWT_SECRET) console.warn('using the default');\nconst s = process.env.JWT_SECRET || 'secret';",
    ],
    ['a guard in another file', "const s = process.env.JWT_SECRET || 'secret';"],
  ])('still reports a fallback with %s', (_how, code) => {
    const res = findings({
      'server/index.ts': code,
      'server/env.ts': "if (!process.env.JWT_SECRET) throw new Error('x');",
    });
    expect(res).toHaveLength(1);
  });

  it('a guard only covers fallbacks, not a secret written directly', () => {
    expect(
      findings({
        'server/index.ts':
          "if (!process.env.JWT_SECRET) throw new Error('x');\nconst JWT_SECRET = 'secret';",
      }),
    ).toHaveLength(1);
  });
});

describe('SECRET-002 in files that only point to the local machine', () => {
  it.each([
    "const BASE_URL = 'http://localhost:5173';",
    "const db = 'postgres://app:pw@127.0.0.1:5432/app';",
    "fetch('https://api.myapp.test/login');",
    "const url = 'http://db:5432'; // a docker service",
    'DB_HOST=localhost',
  ])('pointsOnlyToLocalHosts: %s', (code) => {
    expect(pointsOnlyToLocalHosts(source('x', code))).toBe(true);
  });

  it.each([
    "const url = 'https://myapp.com';",
    "const a = 'http://localhost:3000';\nconst b = 'https://api.stripe.com';",
    'const nothing = 1;',
  ])('pointsOnlyToLocalHosts is false for: %s', (code) => {
    expect(pointsOnlyToLocalHosts(source('x', code))).toBe(false);
  });

  it('ignores example.com links and commented-out URLs', () => {
    expect(
      pointsOnlyToLocalHosts(
        source(
          'x',
          "// see https://docs.myapp.com\nconst a = 'http://localhost:3000';\nconst e = 'user@x.com https://example.com';",
        ),
      ),
    ).toBe(true);
  });

  it.each([
    [
      'e2e/login.spec.ts',
      "const BASE = 'http://localhost:5173';\nconst ADMIN_PASSWORD = 'admin123';",
    ],
    [
      'scripts/maintenance/reset.mjs',
      "const url = 'http://127.0.0.1:54321';\nconst JWT_SECRET = 'secret';",
    ],
    ['seed-local.mjs', "const url = 'http://localhost:54321';\nconst JWT_SECRET = 'secret';"],
  ])('lowers %s to low', (path, code) => {
    expect(one(path, code).severity).toBe('low');
  });

  it('keeps e2e tests and scripts that point elsewhere at their usual severity', () => {
    expect(
      one(
        'e2e/login.spec.ts',
        "const BASE = 'https://staging.myapp.com';\nconst ADMIN_PASSWORD = 'admin123';",
      ).severity,
    ).toBe('medium');
    expect(
      one(
        'scripts/reset.mjs',
        "const url = 'https://xyz.supabase.co';\nconst JWT_SECRET = 'secret';",
      ).severity,
    ).toBe('critical');
  });

  it('lowers a .env that only points to localhost to medium', () => {
    const env =
      'DATABASE_URL=postgres://app:pw@localhost:5432/app\nREDIS_URL=redis://redis:6379\nJWT_SECRET=secret';
    expect(one('.env', env).severity).toBe('medium');
    expect(
      one('server/.env.production', 'APP_URL=https://myapp.com\nJWT_SECRET=secret').severity,
    ).toBe('critical');
    expect(one('.env', 'JWT_SECRET=secret').severity).toBe('critical');
  });

  it('does not lower application code that talks to localhost', () => {
    expect(
      one('server/index.ts', "const url = 'http://localhost:3000';\nconst JWT_SECRET = 'secret';")
        .severity,
    ).toBe('critical');
  });

  it('says that the risk is low in the explanation', () => {
    const fs = findings({ '.env': 'API_URL=http://localhost:3000\nJWT_SECRET=secret' });
    const e = secret002.text.en.explain;
    expect(typeof e === 'function' && e(fs)).toContain(
      '\n.env: They only point to your own machine',
    );
  });
});

describe('SECRET-002 never shows the secret', () => {
  it('masks only the value, not the variable name', () => {
    const f = one('src/app.js', "app.use(session({ secret: 'secret' }));");
    expect(f.evidence).toBe("… secret: '****' }));");
    const g = one('src/config.ts', `const jwtSecret = '${LONG_FAKE}';`);
    expect(g.evidence).not.toContain(LONG_FAKE);
    expect(g.evidence).toContain('****…');
  });

  it('fixPrompt lists locations without values', () => {
    const fs = findings({
      'src/auth.ts': `const JWT_SECRET = '${LONG_FAKE}';`,
      'scripts/seed.ts': "const ADMIN_PASSWORD = 'admin123';",
    });
    const prompt = secret002.text.en.fixPrompt(fs);
    expect(prompt).toContain('src/auth.ts:1');
    expect(prompt).toContain('scripts/seed.ts:1');
    expect(prompt).not.toContain(LONG_FAKE);
    expect(prompt).not.toContain('admin123');
    expect(prompt).toContain('openssl rand -base64 48');
    expect(prompt).toMatch(/rotate|rotarlo/);
    expect(prompt).toContain('JWT_SECRET');
    expect(prompt).toMatch(/admin/i);
  });

  it('explains that sessions can be forged', () => {
    const explain = secret002.text.en.explain as (fs: unknown[]) => string;
    expect(explain([])).toMatch(/create a valid session for any user/);
  });

  it('only mentions admin passwords in the fix when there is one', () => {
    const signingOnly = findings({ 'src/auth.ts': "const JWT_SECRET = 'secret';" });
    expect(secret002.text.en.fix(signingOnly)).not.toContain('admin');
    expect(secret002.text.en.fixPrompt(signingOnly)).not.toContain('admin password:');
  });
});

describe('SECRET-002 severity', () => {
  const sev = (path: string, code: string) => one(path, code).severity;

  it('is critical for weak (public, well-known) values and high for short or hardcoded ones', () => {
    expect(sev('src/auth.ts', "const JWT_SECRET = 'secret';")).toBe('critical');
    expect(sev('src/auth.ts', "const JWT_SECRET = 'abc123xyz';")).toBe('high');
    expect(sev('src/auth.ts', `const JWT_SECRET = '${LONG_FAKE}';`)).toBe('high');
  });

  it('caps local docker-compose files at high, but not prod ones or Dockerfiles', () => {
    expect(sev('docker-compose.yml', '  - JWT_SECRET=changeme')).toBe('high');
    expect(sev('docker-compose.dev.yaml', '  - JWT_SECRET=changeme')).toBe('high');
    expect(sev('compose.yaml', '  - JWT_SECRET=changeme')).toBe('high');
    expect(sev('docker-compose.prod.yml', '  - JWT_SECRET=changeme')).toBe('critical');
    expect(sev('deploy/docker-compose.production.yml', '  - JWT_SECRET=changeme')).toBe('critical');
    expect(sev('Dockerfile', 'ENV JWT_SECRET=changeme')).toBe('critical');
    expect(sev('docker-compose.yml', `  - JWT_SECRET=${LONG_FAKE}`)).toBe('high');
  });

  it('recognizes compose file names', () => {
    expect(isLocalComposeFile('docker-compose.yml')).toBe(true);
    expect(isLocalComposeFile('infra/docker-compose.override.yml')).toBe(true);
    expect(isLocalComposeFile('docker-compose.prod.yml')).toBe(false);
    expect(isLocalComposeFile('config/app.yml')).toBe(false);
  });

  it('adds the local-vs-deploy note only for compose files', () => {
    const note =
      'If you only use this file locally, the risk is low; if you deploy with it, anyone can forge sessions.';
    const explain = secret002.text.en.explain as (fs: unknown[]) => string;
    const compose = findings({ 'docker-compose.yml': '  - JWT_SECRET=changeme' });
    expect(explain(compose)).toContain(`docker-compose.yml: ${note}`);
    const dockerfile = findings({ Dockerfile: 'ENV JWT_SECRET=changeme' });
    expect(explain(dockerfile)).not.toContain(note);
  });
});

describe('SECRET-002 fallback defaults', () => {
  it.each([
    ['src/auth.js', "const s = process.env.JWT_SECRET || 'changeme';"],
    ['src/auth.ts', 'const s = process.env.SESSION_SECRET ?? "changeme";'],
    ['app/config.py', "SECRET_KEY = os.getenv('SECRET_KEY', 'changeme')"],
    ['app/config.py', "SECRET_KEY = os.environ.get('SECRET_KEY') or 'changeme'"],
    ['config/app.php', "'key' => env('APP_KEY', 'changeme'),"],
    ['docker-compose.yml', '      JWT_SECRET: ${JWT_SECRET:-changeme}'],
  ])('marks %s as a fallback: %s', (path, code) => {
    expect(one(path, code).details?.fallback).toBe('true');
  });

  it.each([
    ['src/auth.ts', "const JWT_SECRET = 'changeme';"],
    ['.env', 'JWT_SECRET=changeme'],
    ['src/token.js', "jwt.sign(payload, 'changeme')"],
  ])('does not mark plain literals as fallbacks: %s', (path, code) => {
    expect(one(path, code).details?.fallback).toBe('false');
  });

  describe('prompt', () => {
    const failFast = /must stop immediately with a clear error/;
    const noFallback = /Do not use any fallback instead/;
    const label = /default used when the variable is missing/;
    const prompt = secret002.text.en.fixPrompt;

    it('asks the app to fail at startup, with no fallback, and lists those places', () => {
      const fs = findings({
        'src/auth.js': "const s = process.env.JWT_SECRET || 'changeme';",
        'src/session.js': "const SESSION_SECRET = 'keyboard cat';",
      });
      const text = prompt(fs);
      expect(text).toMatch(failFast);
      expect(text).toMatch(noFallback);
      expect(text).toMatch(label);
      // The fail-fast step lists only the fallback location.
      const step = text.slice(text.indexOf('\n2. '), text.search(failFast));
      expect(step).toContain('src/auth.js:1 (JWT_SECRET)');
      expect(step).not.toContain('src/session.js');
    });

    it('does not add the fail-fast step when there are no fallbacks', () => {
      const text = prompt(findings({ 'src/session.js': "const SESSION_SECRET = 'keyboard cat';" }));
      expect(text).not.toMatch(failFast);
    });
  });
});

describe('SECRET-002 on the fixtures', () => {
  it('finds nothing in either fixture', async () => {
    for (const dir of [
      'test/fixtures/vulnerable-vite-supabase',
      'test/fixtures/clean-vite-supabase',
    ]) {
      expect((await scan(dir, [secret002])).findings).toEqual([]);
    }
  });
});

describe('SECRET-002 obvious test values in test files', () => {
  it.each([
    ['src/server/turnstile.test.ts', 'secretKey: "test-only-fake-turnstile-secret",'],
    ['tests/auth.test.ts', "const JWT_SECRET = 'test-jwt-secret';"],
    ['src/__tests__/session.ts', "const SESSION_SECRET = 'fake_session_value_0000';"],
    ['spec/auth.spec.js', "const JWT_SECRET = 'jwt-signing-key-for-mock';"],
    ['tests/test_app.py', "SECRET_KEY = 'flask-key-mock'"],
    ['e2e/login.spec.ts', "const JWT_SECRET = 'value-test_only-0000';"],
  ])('reports %s as low', (path, code) => {
    expect(one(path, code).severity).toBe('low');
  });

  it('keeps test files with values that do not say "test" at medium', () => {
    expect(one('tests/auth.test.ts', "const JWT_SECRET = 'secret';").severity).toBe('medium');
    expect(one('tests/auth.test.ts', "const JWT_SECRET = 'my-latest-secret';").severity).toBe(
      'medium',
    );
  });

  it('does not lower test values outside test files', () => {
    expect(one('src/auth.ts', "const JWT_SECRET = 'test-secret';").severity).toBe('critical');
    expect(one('README.md', 'JWT_SECRET=test-secret').severity).toBe('medium');
  });
});

describe('SECRET-002 passwords next to a real email in local scripts', () => {
  const script = (email: string) =>
    `const url = 'http://localhost:54321';\nconst adminEmail = '${email}';\n` +
    `const adminPassword = 'FakePw00';\n`;

  it('reports the password as medium, without the "local" note', () => {
    const f = one('scripts/update-admin.mjs', script('owner@myapp.com'));
    expect(f.severity).toBe('medium');
    expect(f.details).toMatchObject({ kind: 'password', nearRealEmail: 'true' });
    expect(f.details?.local).toBeUndefined();
    expect(JSON.stringify(f)).not.toContain('owner@myapp.com');
  });

  it.each([
    'admin@example.com',
    'admin@mail.example.org',
    'admin@myapp.test',
    'admin@box.local',
    'admin@localhost.localhost',
  ])('keeps it low next to an example email (%s)', (email) => {
    expect(one('scripts/update-admin.mjs', script(email)).severity).toBe('low');
  });

  it('keeps it low when the email is far away, commented out or not a whole literal', () => {
    const far = script('example@example.com') + '\n'.repeat(12) + "const to = 'owner@myapp.com';";
    expect(one('scripts/update-admin.mjs', far).severity).toBe('low');
    const commented = script('a@example.com') + "// const to = 'owner@myapp.com';";
    expect(one('scripts/update-admin.mjs', commented).severity).toBe('low');
    const notLiteral = script('a@example.com') + "const msg = 'write to owner@myapp.com';";
    expect(one('scripts/update-admin.mjs', notLiteral).severity).toBe('low');
  });

  it('does not raise signing secrets in local scripts', () => {
    const code =
      "const url = 'http://localhost:54321';\nconst email = 'owner@myapp.com';\nconst JWT_SECRET = 'secret';";
    expect(one('scripts/reset.mjs', code).severity).toBe('low');
  });
});

describe('SECRET-002 servers in the root folder', () => {
  const SWAGGER = "const docs = { openapi: '3.0.0', servers: [{ url: 'http://localhost:3000' }] };";
  const VERIFY = "jwt.verify(token, 'secret', (err, user) => {});";

  it.each([
    ['server.js', `const app = express();\n${SWAGGER}\n${VERIFY}`],
    ['index.mjs', `${SWAGGER}\n${VERIFY}\nhttp.createServer(handler);`],
    ['app.ts', `${SWAGGER}\n${VERIFY}\nserver.listen(3000);`],
    ['main.ts', `${VERIFY}\nDeno.serve(handler);\nconsole.log('http://localhost:8000');`],
  ])('%s stays critical when its only URL is localhost', (path, code) => {
    const f = one(path, code);
    expect(f.severity).toBe('critical');
    expect(f.details?.local).toBeUndefined();
  });

  it.each([
    ['a root script that starts no server', 'check.mjs', `${SWAGGER}\n${VERIFY}`],
    ['a commented-out server', 'check.mjs', `// app.listen(3000);\n${SWAGGER}\n${VERIFY}`],
    ['a server in scripts/', 'scripts/mock.mjs', `${SWAGGER}\n${VERIFY}\napp.listen(3000);`],
    ['a test that starts a server', 'e2e/api.test.ts', `${SWAGGER}\n${VERIFY}\napp.listen(3000);`],
  ])('%s is still low', (_, path, code) => {
    expect(one(path, code).severity).toBe('low');
  });
});

describe('SECRET-002 messages about a password', () => {
  it.each([
    'Password must be at least 8 characters',
    'The admin password is required',
    "Passwords don't match, enter it again",
    'La contraseña debe tener al menos 8 caracteres',
    'A senha deve ter no mínimo 8 caracteres',
    'Las contraseñas no coinciden',
    'Please enter a password',
    'At least 8 characters',
  ])('is not a password: %s', (text) => {
    expect(findings({ 'src/form.ts': `const errors = { adminPassword: "${text}" };` })).toEqual([]);
  });

  it.each([
    ['a sentence with a password in it', "const adminPassword = 'Admin must use Welcome2024!';"],
    ['a common password in a message', "const adminPassword = 'Password must be: Sunshine';"],
    ['numbers', "const adminPassword = 'Password must be 12345678';"],
    ['a sentence', "const adminPassword = 'this must be a strong password';"],
    ['a description', "const adminPassword = 'default password is letmein, required';"],
    ['the same words with no message', "const adminPassword = 'enter sandman forever';"],
    ['a phrase', "const adminPassword = 'correct horse battery staple';"],
    ['a value to be changed', "const adminPassword = 'you must change this';"],
    ['two words', "const adminPassword = 'must enter';"],
    ['part of a word', "const adminPassword = 'mustard centers rule';"],
    ['a default', "const p = process.env.ADMIN_PASSWORD || 'password must be set';"],
    ['a signing secret', "const jwtSecret = 'this secret must be long';"],
  ])('still reports %s', (_name, code) => {
    expect(findings({ 'src/app.ts': code })).toHaveLength(1);
  });
});

describe('SECRET-002 sentences in configuration files', () => {
  it.each([
    ['appsettings.json', '{ "adminPassword": "password must be 8 characters" }'],
    ['.env', 'ADMIN_PASSWORD="this must be a strong password"'],
    ['Dockerfile', 'ENV ADMIN_PASSWORD="this must be a strong password"'],
    ['docker-compose.prod.yml', 'ADMIN_PASSWORD: "this must be a strong password"'],
  ])('are the password: %s', (path, content) => {
    expect(findings({ [path]: content })).toHaveLength(1);
  });

  it('are still masked when they are not reported', () => {
    const text = "adminPassword: 'tulips must enjoy sunlight'";
    expect(secret002.secretsIn!(text)).toEqual(['tulips must enjoy sunlight']);
  });
});

describe('SECRET-002 in CI files', () => {
  const severity = (path: string, value: string) =>
    findings({ [path]: `env:\n  NEXTAUTH_SECRET: ${value}` }).map((f) => f.severity);

  it.each([
    '.github/workflows/ci.yml',
    'apps/web/.github/workflows/test.yaml',
    '.gitlab-ci.yml',
    '.circleci/config.yml',
    'azure-pipelines.yml',
    'bitbucket-pipelines.yml',
    '.travis.yml',
    '.gitlab/ci/test.yml',
  ])('a well-known value is medium: %s', (path) => {
    expect(severity(path, 'test')).toEqual(['medium']);
    expect(severity(path, 'my-super-secret')).toEqual(['medium']);
  });

  it('any other value keeps its severity', () => {
    expect(severity('.github/workflows/ci.yml', realisticValue(40))).toEqual(['high']);
    expect(severity('.github/workflows/ci.yml', 'kx82hq')).toEqual(['high']);
  });

  it('the same value anywhere else is still critical', () => {
    for (const path of ['config/app.yml', '.github/app.yml', 'k8s/deploy.yml']) {
      expect(severity(path, 'test')).toEqual(['critical']);
    }
  });

  it('explains when it does matter', () => {
    const fs = findings({ '.github/workflows/ci.yml': 'env:\n  JWT_SECRET: test' });
    const explain = secret002.text.en.explain as (f: typeof fs) => string;
    expect(explain(fs)).toContain('.github/workflows/ci.yml: in a file for automatic tests');
    expect(secret002.text.en.fixPrompt(fs)).toContain('If the value is only a filler');
    expect(secret002.text.en.fixPrompt(fs)).not.toContain('Remove the literal');
  });
});
