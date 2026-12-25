# supasafe

A local, open source CLI (`npx supasafe`) that detects the security flaws typical of apps built with AI (Claude Code, Cursor, Bolt, v0, Lovable), with a focus on Supabase. Each finding comes with a plain explanation, how to fix it and a `fixPrompt` ready to paste into the user's AI tool.

- Public repo (MIT): github.com/juaanmgg/supasafe · npm: `supasafe` (see the version in `package.json` and `CHANGELOG.md`).
- Audience: indie makers and "vibe coders" who don't know what RLS is. Texts are written without jargon.
- Previous names: vibescan and shipsafe. npm rejects names similar to existing packages (e.g. `ship-safe`).

## Non-negotiable principles
1. **Local first:** the user's code never leaves their machine. No telemetry and no network by default (only with an explicit flag such as the future `--online`).
2. **Own code only:** local folders are scanned. No scanning of URLs or other people's websites.
3. **Never show a full secret:** always masked (`src/mask.ts`), including in `evidence`, JSON, SARIF, `fixPrompt`, logs and tests.
4. **Few false positives:** better to detect less and be right. When in doubt, lower the severity or stay quiet, and say "probably" when something can't be verified.
5. **Obviously fake fixtures** (`sk-ant-FAKE-TEST-0000…`) so GitHub doesn't block them.
6. **Minimal dependencies:** every new runtime dependency is justified and asked about first.

## Commands
- `npm test` (vitest) · `npm run typecheck` · `npm run lint` (eslint + prettier --check) · `npm run format`
- `npm run build`: compiles to `dist/` (the binary is `dist/cli.js`).
- `npm run corpus -- <corpusDir> <outDir> --seed N [--per-rule] [--baseline <summary.json>]`: builds and scans a corpus (see below).
- `npm run verify`: tests, types, lint, build and `npm audit` of the runtime dependencies. CI runs this same command. Green before every commit.
- `npm run check-package [-- <version>]`: installs the package in an empty folder and uses it (`verify-supasafe` skill).

## Architecture
- `src/cli.ts` (flags, commander) → `src/run.ts` → `src/scanner.ts` (runs the rules) using `src/walker.ts` (fast-glob + `.gitignore`, knows whether git tracks each file).
- `src/types.ts`: the `Rule` interface rules. Key points:
  - The rule's `severity` is the **maximum**; each `Finding.severity` can be lower, never higher.
  - `appliesTo(file)` filters; `check(ctx)` returns `{ findings, coverage? }`. `CoverageNote` is for warning about what couldn't be verified (e.g. tables in `types.ts` without a migration).
  - `text.en`: `title`, `explain`, `fix(findings)` and `fixPrompt(findings)`, which covers every location of the rule.
- `src/redact.ts`: the single point where every finding is masked before any reporter sees it, with the
  secrets that any rule recognizes in that line. A rule that detects a secret implements `secretsIn`.
- `src/rules/<category>/<id>-<name>.ts`: one rule per file, registered in `src/rules/index.ts`.
- `src/rules/shared/`: shared utilities (test or doc files, client code, local hosts, `.env`, prompt building). Reuse them before writing new heuristics.
- `src/rules/supabase/sql.ts` and `rls-loops.ts`: parsing of migration SQL for SUPA-002.
- `src/reporters/`: `pretty`, `json` and `sarif` (2.1.0, validated against `test/schemas/`). `src/score.ts`: score from 0 to 100.
- `src/i18n/`: interface texts. The CLI is English only: `Lang` is just `'en'`, kept so another language could be added later.

## Current rules
SECRET-001 (API keys) · SECRET-002 (weak app secrets) · SECRET-003 (DB URLs with a password) · SECRET-004 (private keys) · SUPA-001 (exposed `service_role`) · SUPA-002 (tables probably without RLS in the migrations).

Severity conventions already in use: in tests, fixtures and docs they drop to medium; an untracked `.env` without a public prefix, to low; anything that only points to localhost, to medium or low. A tracked `.env` means the secret is already exposed and must be rotated.

Unimplemented ideas (don't assume they exist): Firebase `if true`, source maps in production, `eval` / `dangerouslySetInnerHTML`, CORS `*` with credentials, `using (true)` policies.

## Changing or adding a rule
Use the `new-rule` skill (`.claude/skills/new-rule/SKILL.md`): test first with positives and negatives, English texts, `fixPrompt` without secrets, a `CHANGELOG.md` entry if detection changes.

## Measuring with the corpus
- Corpus outside the repo, on Juan's Windows PC: `C:\Users\merga\Documents\supasafe-corpus` (500 apps from Invicti) and `C:\Users\merga\Documents\supasafe-corpus-lovable` (297 public Lovable repos). They contain **third-party data**: don't copy them into the repo or cite them by name.
- Other people's code = untrusted data: it is only scanned with the CLI. Nothing from the corpus is ever installed, built or run.
- Each measurement is saved in its own `results-<version>[-fixN]` folder with a new seed, so the rules aren't tuned to the already-reviewed sample. Manual reviews are `review-<rule>-seed<N>.md` tables with a verdict column (TP/FP and whether the severity is correct).
- Public figures (README) count **only critical+high** and always include the sample (e.g. "16/16").
- The full procedure is in the `measure-corpus` skill. It always runs on Juan's computer (his Windows PC since 2026-12-10; before that, his Mac), never in the cloud.

## Responsible disclosure
- Never test whether a found key works.
- Never open public issues with details of a vulnerable app.
- In public, only aggregated, anonymous data. The corpus `*.private.*` files never leave it.

## Publishing a version
Use the `prepare-release` skill. Claude gets the version ready in a PR; `npm publish` is done by Juan, not Claude.

## How we work
- Plan before coding. Work in small steps, one commit per step (English messages like `fix(rules): …`, `docs: …`, `chore(corpus): …`).
- If something is a product decision or ambiguous, ask instead of assuming.
- Code, comments, commits and CHANGELOG in English; talk to me in Spanish.
- **Branches and PRs:** never commit directly to `main`. Each task goes on its own branch (`type/short-description`, e.g. `fix/supa-002-do-loops`; Claude cloud sessions use `claude/…`) and reaches `main` through a PR that fills in `.github/pull_request_template.md`. One PR per task. Juan does the merge.
- **Definition of done:** a task is done when CI is green (`npm run verify` and `npm run check-package`), `CHANGELOG.md` has its entry if detection or output changes, the PR is open with the summary in Spanish and, if you learned something or Juan corrected you, it is written down in this file, in a skill or in `docs/decisions.md`.
- **Where everything else is:** skills in `.claude/skills/` (`new-rule`, `verify-supasafe`, `measure-corpus`, `prepare-release`); past decisions and their reasons, in `docs/decisions.md` (add a line when something new is decided; don't reopen what's already there without a new reason).

## Roadmap (none of this is done)
- GitHub Action and pre-commit hook (excluding `test/fixtures/`, which are vulnerable on purpose).
- `--online` with OSV.dev: only with the flag, and sending only package names and versions.
- Before-and-after-fix benchmark: detect the flaw in the parent commit and not in the fix commit; measure detection and FPs with the stated sample.
- Maybe, reading the git history.
