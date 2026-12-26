import { createHash } from 'node:crypto';
import { excerpt, isNamePosition, looksLikeName, maskSecret } from '../../mask.js';
import type { Finding, Rule, Severity, SourceFile } from '../../types.js';
import { isNodeScript } from '../shared/client-files.js';
import { isLocalHost } from '../shared/local-hosts.js';
import { at, bullets, detail as d } from '../shared/prompt.js';
import { gitDetail, withEnvGitNote } from '../shared/env-files.js';
import { isTest, isTestOrDoc, PLACEHOLDER, withExampleNote } from '../shared/test-or-doc.js';

const ID = 'SECRET-002';

/**
 * Names of secrets that belong to the app itself, compared after lowercasing and removing
 * "_", "-" and ".". Kept narrow on purpose: JWT_KEY or SESSION_KEY are often just the name of a
 * localStorage entry, and PUSHER_APP_KEY-style keys are public.
 */
const SIGNING_EXACT = new Set([
  'secretkey', // Django, Flask
  'secretkeybase', // Rails
  'appkey', // Laravel
  'appsecretkey',
  'djangosecretkey',
  'flasksecretkey',
  'signingsecret',
  'tokensecret',
]);
const SIGNING_PATTERNS = [
  /jwt.*secret/, // JWT_SECRET, JWT_SECRET_KEY, jwtAccessSecret
  /(?:access|refresh)tokensecret$/,
  /(?:session|cookie|auth)secrets?$/, // SESSION_SECRET, COOKIE_SECRET, NEXTAUTH_SECRET, AUTH_SECRET
];
const PASSWORD_PATTERNS = [/(?:admin|superuser)(?:password|pass|pwd)$/];

const normalize = (name: string) => name.toLowerCase().replace(/[^a-z0-9]/g, '');

/** JWT_SECRET_SHA256, ADMIN_PASSWORD_HASH...: a digest of the secret, not the secret itself. */
const DIGEST_NAME = /(?:hash|hashed|sha\d*|md5|digest|fingerprint|checksum)$/;

function secretKind(name: string): 'signing' | 'password' | undefined {
  if (DIGEST_NAME.test(normalize(name))) return undefined;
  // For dotted names (settings.SECRET_KEY, spring.jwt.secret) try every trailing part.
  const parts = name.split('.');
  for (let i = parts.length - 1; i >= 0; i--) {
    const n = normalize(parts.slice(i).join(''));
    if (SIGNING_EXACT.has(n) || SIGNING_PATTERNS.some((re) => re.test(n))) return 'signing';
    if (PASSWORD_PATTERNS.some((re) => re.test(n))) return 'password';
  }
  return undefined;
}

/** Values copied from tutorials and docs. Compared after normalizing. */
const WEAK_WORDS = [
  'secret',
  'changeme',
  'changethis',
  'change',
  'replace',
  'your',
  'mykey',
  'password',
  'passw0rd',
  'keyboardcat',
  'default',
  'example',
  'sample',
  'placeholder',
  'insecure',
  'admin',
  'test',
  'dev',
  'demo',
  'qwerty',
  '12345',
  'letmein',
];

/** Recommended minimum length for a signing secret (32 random bytes ≈ 43 base64 chars). */
const MIN_LENGTH = 32;

/**
 * SHA-256 of long example secrets published in popular docs and copied verbatim by AI tools
 * (stored hashed so the values themselves are not in this repo):
 * - FastAPI "OAuth2 with JWT" tutorial SECRET_KEY
 */
const KNOWN_EXAMPLE_SHA256 = new Set([
  '570dad43de1af4c925f92c16a68a50936da42b7dd6fdeb24850507a1199aac89',
]);
const sha256 = (v: string) => createHash('sha256').update(v).digest('hex');

type Strength = 'weak' | 'short' | 'hardcoded';

function strength(value: string): Strength {
  const n = normalize(value);
  if (WEAK_WORDS.some((w) => n.includes(w)) || KNOWN_EXAMPLE_SHA256.has(sha256(value))) {
    return 'weak';
  }
  if (value.length < MIN_LENGTH) return 'short';
  return 'hardcoded';
}

/** Values that are not a secret at all: references, templates, env var names, empty strings. */
function isNotALiteral(value: string, name: string): boolean {
  const v = value.trim();
  if (v === '' || v.length < 3) return true;
  if (/^(?:\$|%|\{\{|<%|#\{|@)/.test(v) || /\$\{|\{\{/.test(v)) return true; // ${X}, {{ x }}, %(x)s, %env(X)%
  if (/^(?:\/|\.{1,2}\/|~\/)|\.(?:pem|key|crt|p12|jks)$/i.test(v)) return true; // a path to a key file
  if (/^[A-Z][A-Z0-9_]{2,}$/.test(v)) return true; // 'JWT_SECRET': the name of an env var
  if (normalize(v) === normalize(name)) return true; // secret_key: 'secret_key' (a field name)
  if (/^(?:true|false|null|none|nil|undefined|required|string|env)$/i.test(v)) return true;
  if (/^<[^<>]+>$/.test(v)) return true; // <replace-with-secret>: a template never filled in
  if (/^[A-Z][a-z]+(?: [A-Za-z]+)+$/.test(v)) return true; // 'Secret key' (a UI label)
  return false;
}

/** "Password must...", "The admin password is required", "Las contraseñas no coinciden"... */
const ABOUT_PASSWORD = new RegExp(
  String.raw`^(?:(?:the|your|la|las|a|as|sua|su|tu|le|das)\s+)?(?:(?:new|admin|administrator)\s+)?` +
    String.raw`(?:passwords?|contraseñas?|senhas?|mot de passe|passwort)\s+(?:(?:de|do|del)\s+(?:admin|administrador)\s+)?` +
    String.raw`(?:must|cannot|can't|don't match|do not match|is (?:required|invalid|incorrect|wrong|too|not)|` +
    String.raw`debe|es (?:obligatoria|incorrecta|demasiado)|no coinciden|deve|é (?:obrigatória|inválida)|não coincidem|doit|muss)(?!\p{L})`,
  'iu',
);
/** "Enter your password", "Please enter a password", "At least 8 characters" */
const REQUEST =
  /^(?:please )?enter (?:your|the|an?) |^(?:at least|al menos|pelo menos|minimum) \d+ /i;

/**
 * adminPassword: 'Password must be at least 8 characters'. A sentence is not enough, because people
 * do use them ("this must be a strong password"), and nor is one that gives the password.
 */
function isMessage(value: string): boolean {
  const text = value.trim();
  return (
    (ABOUT_PASSWORD.test(text) || REQUEST.test(text)) &&
    // "Password must be: Sunshine", "Admin123", "123456"
    !/:|\d{4}/.test(text) &&
    !text.split(/\s+/).some((w) => /\d/.test(w) && /\p{L}/u.test(w)) &&
    !/chang|cambi|troca|mud[ae]/i.test(text)
  );
}

// ------------------------------------------------------------------ which files

const CODE = /\.(?:[cm]?[jt]sx?|py|rb|php|go|java|kt|cs|rs|ex|exs|scala|groovy)$/;
const CONFIG = /\.(?:ya?ml|toml|ini|cfg|conf|properties|json|xml)$/;
const DOTENV = /(?:^|\/)\.env(?:\.[a-z0-9_-]+)?$/i;
const DOTENV_TEMPLATE = /(?:^|\/)\.env\.(?:example|sample|template|dist|defaults?|tpl|test)$/i;
const DOCKERFILE = /(?:^|\/)Dockerfile(?:\.[\w.-]+)?$/;
/** Markdown docs often show config blocks (JWT_SECRET=...); reported as medium, like tests. */
const DOCS = /\.(?:md|mdx|markdown)$/i;
const NOT_APP_CODE = [
  // Development-only configuration (Phoenix config/dev.exs, Rails development.rb, .env.test...).
  /(?:^|\/)config\/(?:dev|test)\.exs$/,
  /(?:^|\/)config\/environments\/(?:development|test)\.rb$/,
  /(?:^|\/)settings\/(?:dev|development|local|test)\.py$/,
  /(?:^|\/)appsettings\.Development\.json$/,
  /(?:^|\/)\.env\.(?:development|dev|test|local)$/i,
  /(?:^|\/)(?:locales?|i18n|lang|translations)\//,
  /(?:^|\/)(?:package|package-lock|composer|tsconfig|jsconfig)\.json$/,
  /(?:^|\/)[^/]*\.lock$/,
];

function appliesTo(file: SourceFile): boolean {
  const p = file.path;
  if (NOT_APP_CODE.some((re) => re.test(p)) || DOTENV_TEMPLATE.test(p)) return false;
  return CODE.test(p) || CONFIG.test(p) || DOTENV.test(p) || DOCKERFILE.test(p) || DOCS.test(p);
}

/** Files that can have texts for people. In a .env or a Dockerfile, a sentence is the password. */
const MESSAGES = /\.(?:[cm]?[jt]sx?|vue|svelte|py|rb|php)$/;

/** Files where values can be unquoted (KEY=value, key: value). */
const isUnquotedConfig = (p: string) =>
  DOTENV.test(p) ||
  DOCKERFILE.test(p) ||
  DOCS.test(p) ||
  /\.(?:ya?ml|toml|ini|cfg|conf|properties)$/.test(p);

// ------------------------------------------------------------------ patterns

const NAME = String.raw`[A-Za-z_][A-Za-z0-9_.-]*`;
const Q = String.raw`(['"\`])`;
/** []byte("x") in Go, b'x' in Python, Buffer.from('x') / new TextEncoder().encode('x') in JS. */
const WRAP = String.raw`(?:\[\]byte\(\s*|Buffer\.from\(\s*|new TextEncoder\(\)\.encode\(\s*|b(?=['"]))?`;
const VAL = String.raw`([^'"\`\n]*)`;

/** JWT_SECRET = "x", jwtSecret: 'x', 'SECRET_KEY' => 'x', app.config['SECRET_KEY'] = "x" */
const ASSIGN = new RegExp(
  String.raw`(?<![A-Za-z0-9_])(${NAME})['"]?\]?\s*(?::\s*[A-Za-z_][\w.<>\[\]|]*\s*(?==))?(?:=(?![=>~])|:(?![:=])|=>)\s*${WRAP}${Q}${VAL}\2`,
  'g',
);
/** KEY=value or key: value without quotes, optionally after "- ", "ENV " or "export ". */
const UNQUOTED = new RegExp(
  String.raw`^\s*(?:-\s*|ENV\s+|export\s+)?(${NAME})\s*[:=]\s*([^\s'"#][^\s#]*)\s*(?:#.*)?$`,
);
/** ${JWT_SECRET:-changeme} in docker-compose or shell. */
const SHELL_DEFAULT = new RegExp(String.raw`\$\{(${NAME}):?-([^}\s]+)\}`, 'g');
/** process.env.JWT_SECRET || 'x', os.getenv("SECRET_KEY", "x"), env('APP_KEY', 'x')... */
const ENV_FALLBACK = new RegExp(
  String.raw`(?:process\.env\.(${NAME})|process\.env\[['"](${NAME})['"]\]|(?:getenv|environ\.get|env|Getenv|getEnv|Deno\.env\.get|ENV\.fetch|config)\(\s*['"](${NAME})['"])\s*\)?\s*(?:\|\||\?\?|,|\bor\b)\s*${WRAP}${Q}${VAL}\4`,
  'g',
);
/** jwt.sign(payload, 'secret'), jwt.verify(token, "secret") */
const JWT_CALL = new RegExp(
  String.raw`\bjwt\.(?:sign|verify)\(\s*[^,()]+(?:\([^)]*\))?\s*,\s*${Q}${VAL}\1`,
  'g',
);
/** session({ secret: 'keyboard cat' }), cookieParser('secret') */
const SESSION_CALL = new RegExp(
  String.raw`\b(?:session|expressSession|cookieSession)\(\s*\{[^}]*?\bsecrets?\s*:\s*\[?\s*${Q}${VAL}\1|\bcookieParser\(\s*${Q}${VAL}\3`,
  'g',
);

interface Match {
  name: string;
  value: string;
  kind: 'signing' | 'password';
  column: number;
  /** Index of the value in the line. */
  valueIndex: number;
  /** The value is a default used when an environment variable is missing. */
  fallback: boolean;
}

function matchesOnLine(line: string, unquoted: boolean): Match[] {
  const out: Match[] = [];
  const add = (
    m: RegExpMatchArray,
    name: string,
    value: string,
    fallback = false,
    kind = secretKind(name),
  ) => {
    if (!kind || isNotALiteral(value, name)) return;
    // Every pattern ends with the value (plus a closing quote or brace), so search from the end.
    const valueIndex = m.index! + m[0].lastIndexOf(value);
    out.push({ name, value, kind, column: m.index! + 1, valueIndex, fallback });
  };

  // Fallback patterns first, so a value matched twice keeps the fallback flag.
  for (const m of line.matchAll(ENV_FALLBACK)) {
    add(m, m[1] ?? m[2] ?? m[3] ?? '', m[5] ?? '', true);
  }
  for (const m of line.matchAll(SHELL_DEFAULT)) add(m, m[1]!, m[2]!, true);
  for (const m of line.matchAll(ASSIGN)) add(m, m[1]!, m[3] ?? '');
  if (unquoted) {
    const m = UNQUOTED.exec(line);
    if (m) add(m, m[1]!, m[2]!);
  }
  for (const m of line.matchAll(JWT_CALL)) add(m, 'jwt.sign', m[2] ?? '', false, 'signing');
  for (const m of line.matchAll(SESSION_CALL)) {
    add(m, 'session secret', m[2] ?? m[4] ?? '', false, 'signing');
  }

  // The same value can be matched by two patterns (e.g. ASSIGN and ENV_FALLBACK).
  const seen = new Set<string>();
  return out.filter((x) => (seen.has(x.value) ? false : (seen.add(x.value), true)));
}

/** Our own names for secrets passed directly to a function, with no name in the code. */
const LABELS = new Set(['jwt.sign', 'session secret']);

/** The name to show. One that could have another secret glued to it is not shown. */
function safeName(line: string, { name, column }: Match): string {
  if (LABELS.has(name)) return name;
  const index = line.indexOf(name, column - 1);
  return looksLikeName(name) && isNamePosition(line, index) ? name : 'app secret';
}

/** Longer lines are minified code or data. */
const MAX_LINE = 500;

const COMMENT = /^\s*(?:\/\/|#(?!!)|\*|\/\*|--|;|<!--)/;

const YAML = /\.ya?ml$/;
const TOP_LEVEL_KEY = /^([A-Za-z_][\w-]*):\s*(?:#.*)?$/;
const DEV_SECTION = /^(?:development|dev|test|testing|local)$/i;

/**
 * docker-compose files are often only used to run the app locally, so they are reported as high at
 * most. Files whose name says "prod" are deployment files and keep the full severity. Dockerfiles
 * have no exception: an ENV line is baked into the image.
 */
export function isLocalComposeFile(path: string): boolean {
  const name = path.split('/').pop() ?? '';
  return /^(?:docker-)?compose[^/]*\.ya?ml$/i.test(name) && !/prod/i.test(name);
}

/**
 * Continuous integration files: GitHub Actions, GitLab, CircleCI, Travis... The build and
 * the tests need some value for each variable, and a known one is what people write.
 */
export const isCiFile = (path: string): boolean =>
  /(?:^|\/)(?:\.github\/workflows\/[^/]+|\.circleci\/config|\.gitlab-ci|\.gitlab\/ci\/[^/]+|\.travis|\.drone|azure-pipelines|bitbucket-pipelines)\.ya?ml$/i.test(
    path,
  );

// ------------------------------------------------------------------ local-only files

/** Hosts in URLs (postgres://u:p@db:5432, http://localhost:3000) and in *_HOST=value lines. */
const URL_HOST = /\b[a-z][a-z0-9+.-]*:\/\/(?:[^@/\s'"`]*@)?(\[[^\]]+\]|[^:/\s'"`?#)\\]+)/gi;
const HOST_SETTING = /^\s*(?:export\s+)?[A-Z0-9_]*HOST\s*[=:]\s*['"]?([^\s'"#]+)/i;
/** Reserved example domains (RFC 2606) show up in test data and docs links, not in real config. */
const EXAMPLE_HOST = /(?:^|\.)example\.(?:com|org|net)$/i;

/**
 * The file only talks to the developer's own machine: it names at least one host, and every host
 * is local (localhost, 127.0.0.1, *.local, *.test, docker service names).
 */
export function pointsOnlyToLocalHosts(file: SourceFile): boolean {
  const hosts: string[] = [];
  for (const line of file.lines) {
    if (COMMENT.test(line)) continue;
    for (const m of line.matchAll(URL_HOST)) hosts.push(m[1]!);
    const setting = HOST_SETTING.exec(line);
    if (setting) hosts.push(setting[1]!);
  }
  const real = hosts.filter((h) => !EXAMPLE_HOST.test(h));
  return real.length > 0 && real.every(isLocalHost);
}

const STARTS_SERVER =
  /\b(?:express|fastify|createServer)\(|\bnew\s+(?:Hono|Koa|Elysia)\(|\.listen\(|\b(?:Deno|Bun)\.serve\(/i;

/**
 * server.js, index.js... in the root folder: no other file loads them, like a one-off script, but
 * they are the app itself. Their localhost URLs (Swagger "servers", a startup log) say nothing
 * about where they are deployed.
 */
const isRootServer = (file: SourceFile) =>
  !file.path.includes('/') &&
  file.lines.some((line) => !COMMENT.test(line) && STARTS_SERVER.test(line));

/** End-to-end tests and maintenance scripts (scripts/, root-level Node scripts). */
const isTestOrScript = (file: SourceFile, allFiles: SourceFile[]) =>
  (isTestOrDoc(file.path) && !DOCS.test(file.path)) ||
  (isNodeScript(file, allFiles) && !isRootServer(file));

// ------------------------------------------------------------------ guards

const STOPS =
  /\bthrow\b|process\.exit\(|\braise\b|\bpanic\(|log\.Fatal|sys\.exit\(|\bexit\(\s*1\s*\)/;
const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * The fallback can never be used: the same file stops the app when the variable is missing, e.g.
 * if (isProduction && !process.env.SESSION_SECRET) throw new Error(...).
 */
function isGuardedByStop(file: SourceFile, name: string): boolean {
  const n = escapeRe(name);
  const missing = new RegExp(
    String.raw`!\s*(?:process\.env(?:\.${n}\b|\[\s*['"]${n}['"]\s*\])|Deno\.env\.get\(\s*['"]${n}['"]\s*\)|import\.meta\.env\.${n}\b)` +
      String.raw`|process\.env\.${n}\s*={2,3}\s*(?:undefined|null|''|"")` +
      String.raw`|\bnot\s+os\.(?:environ\.get|getenv)\(\s*['"]${n}['"]` +
      String.raw`|['"]${n}['"]\s+not\s+in\s+os\.environ`,
  );
  return file.lines.some(
    (line, i) => missing.test(line) && file.lines.slice(i, i + 4).some((l) => STOPS.test(l)),
  );
}

// ------------------------------------------------------------------ test values and real emails

const TEST_WORD = 'test|fake|dummy|mock|example';
/** "test-secret", "fake_jwt_key", "jwt-secret-for-tests"... but not "latest" or "contest". */
const TEST_VALUE = new RegExp(
  String.raw`^(?:${TEST_WORD})|(?:^|[^a-z])(?:${TEST_WORD})s?$|test[-_ ]?only`,
);

/** A value that says it is only for tests: starts or ends with test/fake/dummy/mock/example. */
export function looksLikeTestValue(value: string): boolean {
  return TEST_VALUE.test(value.toLowerCase().replace(/^[^a-z0-9]+|[^a-z0-9]+$/g, ''));
}

/** A string literal that is exactly an email address. */
const EMAIL_LITERAL = /(['"`])[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)\1/g;
/** Reserved and local domains (RFC 2606 / 6761), used in examples and tests. */
const EXAMPLE_EMAIL_DOMAIN =
  /(?:^|\.)example\.(?:com|org|net)$|\.(?:test|local|localhost|example|invalid)$|^localhost$/i;
const NEAR = 10;

/**
 * A real email (not an example domain) written in the ~10 lines around line `i`: a password next
 * to it is probably a real account's. The email itself is never stored or printed.
 */
function hasRealEmailNear(lines: string[], i: number): boolean {
  return lines
    .slice(Math.max(0, i - NEAR), i + NEAR + 1)
    .some(
      (line) =>
        !COMMENT.test(line) &&
        [...line.matchAll(EMAIL_LITERAL)].some((m) => !EXAMPLE_EMAIL_DOMAIN.test(m[2]!)),
    );
}

/**
 * weak (a public, well-known value) → critical; short or hardcoded → high. Tests and docs → medium:
 * probably an example, but a real secret there is exposed all the same. Obvious test values in
 * test files → low. A well-known value in a CI file → medium. Files that only point to the developer's machine: .env → medium, e2e tests and
 * maintenance scripts → low.
 */
function severityOf(
  path: string,
  value: string,
  s: Strength,
  local: 'script' | 'env' | false,
): Severity {
  if (isTest(path) && looksLikeTestValue(value)) return 'low';
  if (local === 'script') return 'low';
  if (local === 'env' || isTestOrDoc(path)) return 'medium';
  if (s === 'weak' && isCiFile(path)) return 'medium';
  if (s === 'weak' && !isLocalComposeFile(path)) return 'critical';
  return 'high';
}

function check(file: SourceFile, allFiles: SourceFile[]): Finding[] {
  const unquoted = isUnquotedConfig(file.path);
  const example = isTestOrDoc(file.path);
  const onlyLocal = pointsOnlyToLocalHosts(file);
  const local =
    onlyLocal && isTestOrScript(file, allFiles)
      ? 'script'
      : onlyLocal && DOTENV.test(file.path)
        ? 'env'
        : false;
  const yaml = YAML.test(file.path);
  let devSection = false;
  const findings: Finding[] = [];
  file.lines.forEach((line, i) => {
    if (yaml) {
      // In Rails-style YAML, values under "development:" or "test:" never reach production.
      const top = TOP_LEVEL_KEY.exec(line);
      if (top) devSection = DEV_SECTION.test(top[1]!);
      if (devSection) return;
    }
    if (COMMENT.test(line) || line.length > MAX_LINE) return;
    for (const m of matchesOnLine(line, unquoted)) {
      // In tests and docs, obvious placeholders ("your-secret-here") are just instructions.
      if (example && PLACEHOLDER.test(m.value)) continue;
      if (m.fallback && isGuardedByStop(file, m.name)) continue;
      if (m.kind === 'password' && !m.fallback && MESSAGES.test(file.path) && isMessage(m.value)) {
        continue;
      }
      const s = strength(m.value);
      let severity = severityOf(file.path, m.value, s, local);
      // A password typed into a local script next to a real email is probably a real account's.
      const realEmail =
        severity === 'low' &&
        local === 'script' &&
        m.kind === 'password' &&
        !(isTest(file.path) && looksLikeTestValue(m.value)) &&
        hasRealEmailNear(file.lines, i);
      if (realEmail) severity = 'medium';
      findings.push({
        ruleId: ID,
        file: file.path,
        line: i + 1,
        column: m.column,
        severity,
        evidence: excerpt(line, m.valueIndex, m.valueIndex + m.value.length, maskSecret(m.value)),
        details: {
          name: safeName(line, m),
          kind: m.kind,
          strength: s,
          length: String(m.value.length),
          fallback: String(m.fallback),
          ...(local && !realEmail && { local: 'true' }),
          ...(realEmail && { nearRealEmail: 'true' }),
          ...gitDetail(file),
        },
      });
    }
  });
  return findings;
}

// ------------------------------------------------------------------ texts

const isFallback = (f: Finding) => d(f, 'fallback') === 'true';

const label = (f: Finding) => {
  const base = strengthLabel(f);
  return isFallback(f) ? `default used when the variable is missing, ${base}` : base;
};

const strengthLabel = (f: Finding) => {
  const s = d(f, 'strength');
  return s === 'weak'
    ? 'a common value copied from tutorials'
    : s === 'short'
      ? `only ${d(f, 'length')} characters long`
      : 'written directly in the code';
};

const names = (fs: Finding[]) =>
  [...new Set(fs.map((f) => d(f, 'name')))].filter((n) => /^[A-Za-z_][\w]*$/.test(n));
const hasPassword = (fs: Finding[]) => fs.some((f) => d(f, 'kind') === 'password');
const composeFiles = (fs: Finding[]) => [
  ...new Set(fs.filter((f) => isLocalComposeFile(f.file)).map((f) => f.file)),
];

const CI_NOTE =
  'in a file for automatic tests and builds, a value like this is usually only a filler. If this ' +
  'file also publishes your app with it, anyone can log in as any user.';

const ciFillers = (fs: Finding[]) =>
  fs.filter((f) => isCiFile(f.file) && d(f, 'strength') === 'weak');

function withCiNote(explain: string, fs: Finding[]): string {
  const files = [
    ...new Set(
      fs.filter((f) => isCiFile(f.file) && d(f, 'strength') === 'weak').map((f) => f.file),
    ),
  ];
  return files.length === 0 ? explain : `${explain}\n${files.join(', ')}: ${CI_NOTE}`;
}

const LOCAL_NOTE =
  'They only point to your own machine (localhost), so the risk is low as long as this secret is never used in production.';

function withLocalNote(explain: string, fs: Finding[]): string {
  const files = [...new Set(fs.filter((f) => d(f, 'local') === 'true').map((f) => f.file))];
  return files.length === 0 ? explain : `${explain}\n${files.join(', ')}: ${LOCAL_NOTE}`;
}

const EXPLAIN_EN =
  'Your app uses this secret to sign login sessions and tokens: it is the proof that a user ' +
  'really logged in. Anyone who knows it can create a valid session for any user, including ' +
  'the admin, without knowing their password. Values like "secret" or "changeme" are in ' +
  'thousands of tutorials and are the first thing attackers try, and a secret written in the ' +
  'code is known by anyone who sees the code. A default admin password is the same problem: ' +
  'anyone who guesses it is in.';
const numbered = (steps: string[]) => steps.map((st, i) => `${i + 1}. ${st}`).join('\n');
const varList = (fs: Finding[]) => (names(fs).length ? ` (${names(fs).join(', ')})` : '');

const CI_STEP =
  'If the value is only a filler for the tests, leave it and tell me so. If the file also ' +
  'publishes the app, read the value from the secrets of that service.';

/** What to do with the secrets of the app itself, which are not a filler for the tests. */
function appSteps(fs: Finding[]): string[] {
  if (fs.length === 0) return [];
  const fallbacks = fs.filter(isFallback);
  const steps = [
    'Remove the literal values and read each secret from an environment variable' +
      `${varList(fs)}.`,
  ];
  if (fallbacks.length > 0) {
    steps.push(
      'These places read the variable but fall back to a hardcoded value when it is missing:\n' +
        bullets(fallbacks.map((f) => `${at(f)} (${d(f, 'name')})`)) +
        '\nRemove the fallback completely. When the app starts, if the variable is missing or ' +
        'empty it must stop immediately with a clear error, for example "JWT_SECRET is not set. ' +
        'Generate one with: openssl rand -base64 48". Do not use any fallback instead: no other ' +
        'default, no empty string and no secret generated at startup.',
    );
  }
  steps.push(
    'Tell me the command to generate a random secret of at least 32 bytes (for example ' +
      '"openssl rand -base64 48") and where to set it locally (.env, which must be in .gitignore) ' +
      'and in my hosting provider. Add the variable names without values to .env.example.',
    'If the app is already published, remind me to set a NEW random value in production ' +
      '(rotate it), because the old one must be considered public. Explain that this logs everyone out.',
  );
  if (hasPassword(fs)) {
    steps.push(
      'Remove any default admin password: create the admin user from an environment variable or a ' +
        'one-time setup step, and never ship a known password.',
    );
  }
  return steps;
}

function fixPromptEn(fs: Finding[]): string {
  const ci = ciFillers(fs);
  const steps = appSteps(fs.filter((f) => !ci.includes(f)));
  if (ci.length > 0) {
    steps.push(
      `${steps.length > 0 ? 'Except in' : 'These are'} files for automatic tests and builds:\n` +
        `${bullets(ci.map(at))}\n${CI_STEP}`,
    );
  }
  return (
    'My app has weak or hardcoded secrets that are used to sign sessions/login tokens or as ' +
    'admin passwords. Anyone who knows them can log in as any user. They are here:\n' +
    bullets(fs.map((f) => `${at(f)}: ${d(f, 'name')} (${label(f)})`)) +
    `\nPlease:\n${numbered(steps)}\n` +
    'Do not write any real or example secret values in the code.'
  );
}

export const secret002: Rule = {
  id: ID,
  severity: 'critical', // weak; short/hardcoded and local compose files high; weak in CI files, tests, docs and local .env medium; local scripts low
  category: 'secrets',
  appliesTo,
  // Not the weak ones: they are public, and words such as "secret" are all over the report.
  secretsIn: (text) =>
    text.length > MAX_LINE
      ? []
      : matchesOnLine(text, true)
          .map((m) => m.value)
          .filter((v) => strength(v) !== 'weak'),
  check: ({ files, allFiles }) => ({ findings: files.flatMap((f) => check(f, allFiles)) }),
  text: {
    en: {
      title: 'Weak or hardcoded app secret (sessions, login tokens, admin password)',
      explain: (fs) => {
        const compose = composeFiles(fs);
        const base =
          compose.length === 0
            ? EXPLAIN_EN
            : `${EXPLAIN_EN}\n${compose.join(', ')}: If you only use this file locally, the risk is low; if you deploy with it, anyone can forge sessions.`;
        return withEnvGitNote(
          withExampleNote(withCiNote(withLocalNote(base, fs), fs), fs, 'en'),
          fs,
          'en',
          'secret',
        );
      },
      fix: (fs) =>
        [
          '1. Generate a long random secret (for example: openssl rand -base64 48).',
          '2. Store it as an environment variable or in your hosting secrets, read it from there, ' +
            'and make the app refuse to start if it is missing (no fallback value in the code).',
          '3. If the app is already online, replace the secret in production now: everyone will ' +
            'have to log in again, which is expected.',
          ...(hasPassword(fs)
            ? [
                '4. Remove default admin passwords: create the admin account with a password you ' +
                  'choose (from an environment variable or a setup step) and change it if it was ever deployed.',
              ]
            : []),
        ].join(' '),
      fixPrompt: fixPromptEn,
    },
  },
};
