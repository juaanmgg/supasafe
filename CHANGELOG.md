# Changelog

All notable changes to supasafe are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[semantic versioning](https://semver.org/) (while in 0.x, a minor version may change behavior).

## [Unreleased]

## [0.4.0] - 2026-12-31

### Changed

- **SUPA-002** no longer stays quiet when your migrations create tables without RLS and it finds no
  browser code that uses Supabase (a mobile app, another repository, plain requests). It
  names the tables as not verified, with the SQL query to check them. It is a warning: the score and
  the exit code do not change.
- **A folder with nothing to check now ends with exit code 2** and an error, instead of 100/100 and
  exit code 0. If a script runs supasafe on folders that can be empty, take it into account.
- Every file that git tracks is checked, even if `.gitignore` excludes it now. Before, only `.env`
  files were.
- **SECRET-003** and **SECRET-004** warn about database passwords and private keys in files that are
  neither in git nor in `.gitignore`: your next commit could publish them. The score does not change.

### Security

- Names of files, tables and variables with unusual characters are shown in one line, and are not
  copied into the explanations or the fix prompt, which say where to find them instead.

### Added

- The three formats name the files that were not looked at: larger than 1 MB, without permission,
  links to something outside the folder, or not text when they should be. They also warn when the
  project is in a git repository and git is missing or fails. In the JSON, `notices` has the
  warnings and `skipped` every skipped file; in SARIF they are notifications.

### Fixed

- **SECRET-002** no longer takes a message such as "Password must be at least 8 characters" for an
  admin password, and reports well-known values in CI files (`NEXTAUTH_SECRET: test` in
  `.github/workflows`) as medium instead of critical.
- Files saved as UTF-16, as Windows PowerShell does with `echo ... > .env`, are read. Before, they
  were skipped as binary.
- A file or folder without permission no longer stops the whole scan: the rest is checked.
- **SUPA-002** also recognizes the older `@supabase/auth-helpers-*` packages, and tables created
  inside a `do $$ ... $$` block. An escape string (`E'Don\'t'`) or a nested comment no longer hides
  the tables that come after it.
- A client in the root folder imported with an alias (`'@/supabase'`) counts as code of the website.

## [0.3.2] - 2026-12-25

### Security

- Every text of a finding (excerpt, details, file name and fix prompt) is now masked in a single
  place, using the secrets that every rule recognizes in that line. This closes more cases in which
  a report could show a secret. If you shared or uploaded a report made with 0.3.1 or earlier, check
  it for secrets and rotate any you find. Masking is a safety net: always look at a report before
  you share it.
- The excerpt shows the name a value is assigned to only when it looks like the name of a credential.

### Fixed

- **SECRET-003** reads the whole password when it contains an `@` that is not percent-encoded.
  Before, part of it was taken for the host, which could be shown and lower the severity.

## [0.3.1] - 2026-12-25

### Security

- When a line contained more than one secret, the excerpt shown for a finding masked only the secret
  of that finding and could show the others in full, in the terminal, JSON and SARIF. The excerpt now
  shows only the masked value and the name it is assigned to, and hides the rest of the line. What is
  detected and its severity do not change. If you shared or uploaded a report made with 0.3.0 or
  earlier, check it for secrets and rotate any you find.

## [0.3.0] - 2026-12-13

### Added

- **SUPA-002** also reads Drizzle migrations (`drizzle/**/*.sql`) when they run on the Supabase
  database: they use its `auth` schema or RLS, or create a table listed in the generated
  `types.ts`. Their tables are checked for RLS instead of being listed as outside the migrations.
  RLS enabled in either history counts, since their order is unknown.
- **SUPA-002**: when it cannot verify RLS (no migrations, or tables created outside them), the
  warning comes with a read-only SQL query to paste into the Supabase SQL editor. It lists every
  table of the `public` schema with whether RLS is on, its number of policies, and a plain-language
  verdict (RLS off, a policy open to everyone, no policies, OK). The query is in the terminal
  output, in `coverage[].check` of the JSON and as Markdown in the SARIF notification. It is still a
  warning, not a finding: the score does not change.
- **SUPA-002**: the "no SQL migrations" warning also lists the tables found in the generated
  `src/integrations/supabase/types.ts`.

### Changed

- **SUPA-002** reports a table as low, with an explanation, when the repository has an event trigger
  that turns RLS on for every new table (such as Supabase's `ensure_rls` / `rls_auto_enable`).
- **SECRET-001** and **SECRET-003** keep their severity in Markdown docs when the value does not
  look like an example. A password for a real Supabase project is critical even in a README.
- **SECRET-002**: in test files, values that say they are for tests (`test-secret`…) are low instead
  of medium. A password next to a real email in a local maintenance script is medium instead of low.

### Removed

- The Spanish report (`--lang es`) and the `--lang` option: the CLI is English only.

### Fixed

- **SUPA-002** understands a loop in a migration that enables RLS on every table of the `public`
  schema (`for t in select tablename from pg_tables where schemaname = 'public'`, or the same from
  `information_schema.tables`). It covers the tables that exist when it runs; tables created later
  are still checked. Loops over any other query are still not guessed.
- **SUPA-002** no longer reads "create table" written inside a quoted name, such as a policy called
  `"Users can create table rows"`, as a new table.
- **SECRET-001**: a key that spells out the alphabet (`AbCdEfGh...`) was made up, so it is medium
  instead of critical, wherever it is.
- **SUPA-001** ignores made-up `service_role` JWTs: only tokens issued by Supabase, with a project
  and a full-length signature, count.
- **SUPA-002** has fewer false positives:
  - It understands RLS enabled in a loop over a fixed list of tables inside a `DO` block.
    The `format()` string may also hold other statements, such as `grant … ; alter table …`.
  - It remembers RLS enabled on a table before a `create table if not exists` of that table.
  - It ignores tables of loose SQL files that a migration drops.
  - `alter publication … drop table` no longer counts as dropping the table.
  - It recognizes more schema dumps in the root folder (`schema_only.sql` and any `pg_dump` output)
    as proof that a table has RLS.
- **SECRET-002** no longer lowers a secret to low in a root-level server (`server.js`…) whose only
  URLs are localhost, for example in its Swagger/OpenAPI docs.

## [0.2.0] - 2026-12-02

First version prepared for npm.

### Changed

- **Renamed to supasafe** (before `vibescan` and `shipsafe`, neither of them published). Run it
  with `npx supasafe`.
- **SUPA-001** now finds the `service_role` key (JWT or `sb_secret_`) in any file of the
  repository, not only in browser code: Edge Functions, server code, scripts, SQL (for example cron
  jobs), `.env` files and HTML pages. The explanation and the fix depend on where the key is
  (browser, public env variable, server, script). It is medium in tests and docs, low in a `.env`
  that git does not track (without a public prefix), and the public `supabase-demo` key of local
  Supabase is ignored. It only counts real reads of public env variables, not names in strings.
- **SUPA-002** compares `src/integrations/supabase/types.ts` with the migrations and lists the
  tables it cannot verify; reads loose `.sql` files in `supabase/` (medium) and root schema dumps;
  skips rollbacks, tests and `*backup*` folders; follows `create table if not exists`; and says
  "probable", since RLS can also be enabled in the dashboard.
- **SECRET-001**: findings in tests, fixtures and Markdown docs are medium instead of ignored.
- Files under `backend/` count as server code in every rule.
- The scanner tells versioned `.env` files from local ones (`git ls-files`, locally): a versioned
  `.env` means the secret is already exposed and must be rotated. A `.env` committed before being
  added to `.gitignore` is still scanned.

### Added

- **SECRET-002**: weak or hardcoded app secrets (`JWT_SECRET`, `SESSION_SECRET`, `SECRET_KEY`,
  `APP_KEY`, `secret_key_base`, default admin passwords). Medium in tests and docs, medium or low
  when the file only points to localhost; defaults guarded by a startup check, template values
  (`<…>`) and digests of a secret are ignored.
- **SECRET-003**: database URLs with a password (Postgres, MySQL, MariaDB, MongoDB, the Supabase
  pooler), with a fix that starts by resetting the password in the Supabase dashboard.
- **SECRET-004**: private keys (PKCS#8, RSA, EC, OpenSSH, encrypted, PGP), also inside service
  account JSON files. Local development certificate keys (`localhost-key.pem`) are low.
- **SARIF 2.1.0 output** with `--format sarif` for CI and GitHub code scanning, validated against
  the official OASIS schema. `--format pretty|json|sarif` replaces `--json`, which still works.
- `SECURITY.md` (private vulnerability reports) and `THIRD_PARTY_NOTICES.md`.

### Fixed

- AWS key ids are no longer found inside base64 blobs or SRI hashes.
- Root-level Node scripts (for example `apply-migrations.mjs`) are no longer treated as browser
  code.

## 0.1.0 - 2026-11-28

Never published (developed as `vibescan`).

- Command line tool that scans a local project folder, respecting `.gitignore`.
- Rules: **SECRET-001** (API keys in the code), **SUPA-001** (Supabase `service_role` key in
  browser code) and **SUPA-002** (tables without Row Level Security in Supabase migrations).
- Pretty and JSON reports in English and Spanish (`--lang es`), a 0–100 score, a ready-to-paste
  fix prompt per rule, secrets always masked, and exit code 1 on critical or high findings.

[Unreleased]: https://github.com/juaanmgg/supasafe/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/juaanmgg/supasafe/compare/v0.3.2...v0.4.0
[0.3.2]: https://github.com/juaanmgg/supasafe/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/juaanmgg/supasafe/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/juaanmgg/supasafe/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/juaanmgg/supasafe/releases/tag/v0.2.0
