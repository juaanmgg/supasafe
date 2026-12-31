# supasafe

**A free, local security check for apps built with AI tools (Lovable, Bolt, Cursor, Claude, v0…):
it finds exposed keys, leaked Supabase admin keys and tables without Row Level Security, and
gives you a prompt to fix each one.**

```sh
npx supasafe
```

Real output on a small vulnerable Vite + Supabase app (shortened where marked `[…]`):

```
supasafe v0.4.0 · 13 files scanned in my-app

  Score 25/100   4 critical · 1 high · 0 medium · 0 low

────────────────────────────────────────────────────────────────────────────────

  CRITICAL   SECRET-001  API key written directly in the code  (2 places)

   src/lib/ai.ts:1
     const OPENAI_API_KEY = 'sk-proj-****…0000';
   src/lib/claude.ts:2
     'x-api-key': 'sk-ant-****…0000',

   What's wrong
     A secret API key is pasted straight into a file. Anyone who can see your
     code (a public repo, a teammate, or the browser if this file ends up in
     […]

  CRITICAL   SUPA-001  Supabase admin key (service_role) exposed  (2 places)

   src/lib/admin.ts:6
     import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY,
   src/lib/supabase.ts:4
     const SUPABASE_KEY = 'eyJh****…0000';
   […]

  HIGH   SUPA-002  Database table probably without Row Level Security  (1 place)

   supabase/migrations/20240101000000_init.sql:13
     create table public.todos
   […]
```

Every finding comes with a plain-language explanation, step-by-step fix, and a
**ready-to-paste prompt** you can give to Claude, Lovable or Cursor so they fix it for you. It is
made for people who build apps without being security experts.

## What it checks

| Rule       | What it finds                                                                                          | Severity                       |
| ---------- | ------------------------------------------------------------------------------------------------------ | ------------------------------ |
| SECRET-001 | API keys written in the code: Anthropic, OpenAI, Stripe live, AWS, GitHub                              | critical / medium              |
| SECRET-002 | Weak or hardcoded app secrets that sign logins (`JWT_SECRET`, `SECRET_KEY`…), default admin passwords  | critical / high / medium / low |
| SECRET-003 | Database URLs with the password in them (Postgres, MySQL, MongoDB, the Supabase pooler)                | critical / medium / low        |
| SECRET-004 | Private keys (`-----BEGIN … PRIVATE KEY-----`), including service account JSON files                   | critical / medium / low        |
| SUPA-001   | The Supabase `service_role` (admin) key in the repository, in browser code or in a public env variable | critical / medium / low        |
| SUPA-002   | Supabase tables created without Row Level Security in your migrations                                  | high / medium / low            |

Findings in tests, fixtures and docs are usually examples, so they are reported as medium; values
that only point to your own machine (localhost) are low. Full details are [below](#rule-details).

## Usage

Run it in your project folder (requires Node.js 22 or newer), or point it at a folder:

```sh
npx supasafe
npx supasafe path/to/my-app
```

| Option                           | What it does                                                                        |
| -------------------------------- | ----------------------------------------------------------------------------------- |
| `--format <pretty\|json\|sarif>` | Output format: text (default), JSON, or SARIF 2.1.0 for CI and GitHub code scanning |
| `--json`                         | Same as `--format json`                                                             |
| `--version`                      | Show the version                                                                    |
| `--help`                         | Show help                                                                           |

SARIF maps critical and high findings to `error`, medium to `warning` and low to `note`, and puts
each rule's fix in `help`. Secrets stay masked there too.

**Exit codes:** `0` when there are no critical or high findings, `1` when there are (so you can
use it in CI), `2` on errors such as a missing folder or one with nothing to check.

The score goes from 0 to 100. Each rule with findings lowers it (critical −30, high −15,
medium −5, low −2), and any critical finding caps it at 40. When something could not be checked
(for example, a Supabase project with no SQL migrations, so Row Level Security cannot be
verified), the report says so right below the score, in every format. It also names the files that
it could not look at: larger than 1 MB, without permission, or links to another folder. Images,
fonts, compiled files and lockfiles are only counted (`skipped` in the JSON lists all of them).

## Measured on real apps

supasafe 0.4.0 was run on two corpora of real apps. They were only read, never installed or
run, no key was ever tested against a service, and apps are identified only by a hash.

- **Lovable + Supabase:** 297 public GitHub repositories created with Lovable that use
  `@supabase/supabase-js` (last commit in 2026, one repository per owner).
- **Vibe-coded apps:** a random sample of 500 apps (stratified by model) from the
  [harisec/vibe-coded-web-apps](https://huggingface.co/datasets/harisec/vibe-coded-web-apps)
  dataset of apps generated by different AI models. None of them uses Supabase.

| Rule       | Lovable + Supabase (297 apps) | Vibe-coded apps (500 apps) | Findings that were real, in a reviewed sample |
| ---------- | ----------------------------- | -------------------------- | --------------------------------------------- |
| SECRET-001 | 3 apps (1.0%)                 | 0 apps (0%)                | 8/8 (some repeat the same key)                |
| SECRET-002 | 15 apps (5.1%)                | 301 apps (60.2%)           | 20/20 in each corpus (95% CI 83.2%–100%)      |
| SECRET-003 | 7 apps (2.4%)                 | 0 apps (0%)                | 9/9 (2 different passwords)²                  |
| SECRET-004 | 2 apps (0.7%)                 | 0 apps (0%)                | 4/4 (2 different keys)                        |
| SUPA-001   | 19 apps (6.4%)                | n/a (no Supabase apps)     | 16/16 different keys (95% CI 79.4%–100%)      |
| SUPA-002   | 26 apps (8.8%)                | n/a (no Supabase apps)     | 18/20 (95% CI 68.3%–98.8%)¹                   |
| Any rule   | 55 apps (18.5%)               | 301 apps (60.2%)           |                                               |

"Apps" counts apps with at least one **critical or high** finding of that rule. Medium and low
findings (tests, docs, localhost) are left out.

**How the samples were reviewed:** an AI assistant (Claude) read each finding in its code, between
2026-11-28 and 2026-12-31. It was not an independent audit. Each review used the version of the rule
at that moment, and no key was tried, so "real" means that the code shows the problem. For SUPA-002
it means that nothing in the repository turns RLS on: it may still be on in the Supabase dashboard.
The intervals are exact 95% binomial (Clopper-Pearson) intervals. Samples are small and some
findings come from the same app, so the real uncertainty is larger.

¹ Both mistakes are in the same app and are not fixed yet: its migrations turn RLS off for a table,
but also take away every permission of the public roles, so nobody can read it from the browser.

² Critical and medium findings of a random sample of 20, reviewed for 0.3.0. The other 11 were low
(localhost) and also correct. 0.4.0 adds two low findings, both mistakes: made-up localhost
addresses inside a test.

## How it compares

supasafe is meant to sit next to the tools you may already use, not to replace them:

| Tool                             | What it is                                                                                                                                                                    | Especially useful for                                                                 |
| -------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------- |
| Lovable's built-in scan          | A security scan inside Lovable that looks at your live Supabase project                                                                                                       | What only the live database shows, such as RLS enabled from the Supabase dashboard    |
| AI reviewers (Codex Security)    | Security reviews of your code done by an AI model                                                                                                                             | Logic bugs and issues that fixed rules cannot describe                                |
| [ship-safe](https://shipsafe.sh) | A broad scanner for AI-written software (application code, AI agents, MCP servers, dependencies, CI/CD, secrets), with an optional AI layer, that also reads your git history | Wide coverage beyond Supabase, and secrets that only remain in old commits            |
| supasafe                         | A focused, rule-based scanner for apps built with AI tools on Supabase                                                                                                        | Supabase-specific mistakes, explained in plain language with a prompt to fix each one |

What supasafe adds:

- **Depth on Supabase:** tables without Row Level Security in your migrations, the `service_role`
  key anywhere it is written (including SQL cron jobs that call your Edge Functions), and a
  comparison with `src/integrations/supabase/types.ts` that tells you which tables it could not
  verify, with a read-only query to paste into the Supabase SQL editor that checks them for you.
- **Precision measured on real apps:** samples of findings from real apps are reviewed one by one
  and the results are published per rule, mistakes included (see
  [Measured on real apps](#measured-on-real-apps)).
- **A fix prompt for every finding:** a ready-to-paste prompt for Claude, Lovable or Cursor, with
  the secret always masked.
- **Local, free and deterministic:** it runs on your machine with no account or API key, and the
  same code always gives the same findings, so it works as a CI check.

supasafe checks every file in your repository, not just the code your app runs, and tells you when
a `.env` with a secret is versioned in git. It does not read old commits: a key you deleted from
the code is still in your git history, so rotate it anyway (or use a tool that scans the history).

## Privacy: your code never leaves your computer

- **No network:** supasafe makes no network requests.
- **No telemetry:** it does not collect or send anything, not even usage statistics.
- **Secrets always masked** (`sk-ant-****…a1b2`): in the terminal, in JSON, in SARIF and in the fix
  prompts. Masking is a safety net, so look at a report before you share it.
- It only scans local folders you point it at, never websites or URLs, and it never runs code
  from your project.
- It respects your `.gitignore`, except for files that git tracks anyway, and skips `node_modules`,
  `.git`, binary files and files larger than 1 MB.
- Inside a git repository it checks (with `git ls-files`, locally) whether each `.env` file with a
  finding is versioned. If it is, the report says the secret is already exposed in the repository
  and must be rotated; if it only exists on your computer, it tells you to add it to `.gitignore`.
  A file that was committed before being added to `.gitignore` is still scanned. If git is missing or
  does not answer, the report says so.

To report a security problem privately, see [SECURITY.md](SECURITY.md).

## Rule details

**SECRET-001** (critical / medium): API keys written directly in the code: Anthropic, OpenAI, Stripe live, AWS and GitHub. Placeholders like `sk-xxxx` are ignored. In tests and fixtures it is medium: probably an example, but a real key there is exposed too. In Markdown docs it is medium only when the key looks like an example; a real-looking key stays critical. A key that spells out the alphabet (`AbCdEfGh...`) is medium anywhere. The fix depends on where the key is: browser code must move the call to a backend, server code should read it from an environment variable.

**SECRET-002** (critical / high / medium / low): App secrets that are weak or written in the code: `JWT_SECRET`, `SESSION_SECRET`, Django/Flask `SECRET_KEY`, Laravel `APP_KEY`, Rails `secret_key_base`, default admin passwords, `jwt.sign(..., 'secret')`, `session({ secret: ... })` and default values such as `process.env.JWT_SECRET ?? 'secret'`. With them anyone can forge a login session. Well-known values (from tutorials) are critical, or medium in the files of GitHub Actions and other CI services, where they are usually a filler for the tests; short or hardcoded ones are high, and so is anything in a local `docker-compose` file (but not in `*prod*` compose files or Dockerfiles). `.env.example` and development-only config are ignored, and so are messages about a password ("must be at least 8 characters"). In tests, fixtures and Markdown docs it is medium, and obvious placeholders there are ignored; in test files, values that say they are for tests (`test-secret`) are low. A `.env` that only points to localhost is medium, and e2e tests or maintenance scripts that only point to localhost are low. A default value for a missing variable is ignored when the same file stops the app if that variable is missing.

**SECRET-003** (critical / medium / low): Database connection URLs with the password written in them (`postgres://`, `postgresql://`, `mysql://`, `mariadb://`, `mongodb://`, `mongodb+srv://`, including the Supabase pooler) in files of the repository or in browser code. A `.env` or server file that git does not track is where the URL should be and is not reported. Placeholders such as `[YOUR-PASSWORD]`, `<password>`, `${DB_PASSWORD}` or `TU_CONTRASEÑA`, and made-up hosts (`db.SEU_PROJETO.supabase.co`, a Supabase host without a real project ref) are ignored. Low when the host is your own machine (localhost, 127.0.0.1, a docker-compose service); medium in tests and fixtures, and in Markdown docs only when the password looks like an example: a password for a real Supabase project (`db.<ref>.supabase.co`, or the pooler with the user `postgres.<ref>`) stays critical even in a README. The fix starts by resetting the database password in the Supabase dashboard.

**SECRET-004** (critical / medium / low): Private keys (`-----BEGIN ... PRIVATE KEY-----`: PKCS#8, RSA, EC, OpenSSH, encrypted, PGP) in files of the repository, also inside JSON (Firebase/Google service accounts) or code strings. Public keys and certificates are ignored, and so are markers without a real key body (code that checks the marker, templates, placeholders). Key files that git does not track are not findings: if `.gitignore` does not exclude them either, the report warns that your next commit could publish them. Medium in tests, fixtures and docs; low for local development certificate keys (`localhost-key.pem`, `*.local-key.pem`, as made by mkcert). Only the marker is shown, never the key.

**SUPA-001** (critical / medium / low): The Supabase `service_role` (admin) key exposed: hardcoded (JWT or `sb_secret_`) in any file of the repository, including Edge Functions, server code, SQL and committed `.env` files; read from public env vars such as `import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY` in browser code; or stored in a `VITE_`/`NEXT_PUBLIC_` variable, even in a gitignored `.env`, since the build publishes those. Medium in tests and docs. Low in a `.env` file that git does not track and without a public prefix: the key is where it should be, it just must never be committed. Only JWTs issued by Supabase count (`iss` = `supabase`, a project `ref` and a full-length signature): made-up test tokens and the public local-development key (`supabase-demo`) are ignored.

**SUPA-002** (high / medium / low): Tables in your Supabase migrations (`supabase/migrations/`, `supabase/schema.sql`, `supabase/schemas/`) that are created without `enable row level security` (or have it disabled later). Loose `.sql` files right in `supabase/` (e.g. `RUN_ME.sql`) are medium, since they may never have been run; a schema dump in the root (`supabase_export*.sql`, `schema.sql`) that enables RLS on a table clears it. Drizzle migrations (`drizzle/**/*.sql`) are read too when they run on the Supabase database. Other SQL (Prisma migrations, rollbacks, tests, `*backup*` folders) is not read. RLS enabled in a `DO` block loop counts when the loop goes over a fixed list of tables or over every table of `public`. Low when the repository has an event trigger that turns RLS on for every new table. Reported as _probable_, since RLS can also be enabled from the Supabase dashboard. Only reported when your browser code uses the Supabase SDK; if it finds no such code, it names the tables without RLS in a warning. It also warns when there are no migrations to check, and lists the tables in `src/integrations/supabase/types.ts` that no migration creates. For those tables it prints a read-only SQL query for the Supabase SQL editor that shows, for every table of the `public` schema, whether RLS is on, how many policies it has and what that means in plain words. These warnings never lower the score.

More rules are planned: Firebase rules open to everyone, source maps in production builds,
dangerous code such as `eval`, and an opt-in `--online` check of your dependencies against
OSV.dev.

## Development

```sh
npm install
npm test                # vitest
npm run verify          # tests, types, lint, build and npm audit
npm run check-package   # installs the package in an empty folder and uses it
node dist/cli.js test/fixtures/vulnerable-vite-supabase
```

All keys in the test fixtures are fake (`FAKE-TEST`). See [CHANGELOG.md](CHANGELOG.md) for what
changed in each version.

## License

[MIT](LICENSE)

The SARIF 2.1.0 schema used by the tests is © OASIS Open; see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
