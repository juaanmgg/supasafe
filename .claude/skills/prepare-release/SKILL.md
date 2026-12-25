---
name: prepare-release
description: Prepare a new supasafe version for npm (version, CHANGELOG, README figures, checks), leaving it ready for Juan to run npm publish.
---

# Prepare a release

Claude prepares the version in a PR. **Juan publishes**: Claude never runs `npm publish`, nor
creates GitHub tags or releases unless Juan asks.

## 1. Decide the version

- Read `## [Unreleased]` in `CHANGELOG.md`.
- While on 0.x: new rule or behaviour change → minor (0.2.0 → 0.3.0); only false-positive or text
  fixes → patch (0.2.0 → 0.2.1).
- If it isn't clear, propose it to Juan with the reason and wait.

## 2. Changes on a branch

1. `package.json`: bump `version` (and regenerate `package-lock.json` with `npm install --package-lock-only`).
2. `CHANGELOG.md`: rename `## [Unreleased]` to `## [x.y.z] - YYYY-MM-DD`, leave an empty
   `## [Unreleased]` above it and update the comparison links at the end
   (`[Unreleased]: .../compare/vx.y.z...HEAD` and `[x.y.z]: .../compare/v<previous>...vx.y.z`).
3. `README.md`:
   - "Measured on real apps" table: update with the latest measurement (`measure-corpus` skill).
     Only critical+high and always with the sample. If there is no new measurement, leave the
     figures and say so in the PR.
   - "What it checks" and "Rule details": they must match the rules in `src/rules/index.ts`.
   - Look for TODOs or texts about things that don't exist on npm yet.
4. `CLAUDE.md`: "Current rules" must match the code.

## 3. Checks

```bash
npm ci
npm run verify
npm run check-package   # installs the package in an empty folder and uses it
npm pack --dry-run      # check that only dist/, README.md, LICENSE, SECURITY.md and package.json go in
node dist/cli.js --version
node dist/cli.js test/fixtures/vulnerable-vite-supabase   # must exit with a non-zero code
node dist/cli.js test/fixtures/clean-vite-supabase        # must exit with 0
```

Look in `npm pack --dry-run` for any file that must not be published (`.env`, corpus results,
`test/`).

## 4. PR and handover to Juan

PR `chore(release): x.y.z` with the template. At the end of the PR and in the thread, the steps
Juan does after the merge:

```bash
git checkout main && git pull
npm publish            # prepublishOnly runs lint, tests and build
git tag vx.y.z && git push origin vx.y.z
```

Then check the published version with `npm run check-package -- x.y.z`. Write down in `docs/decisions.md` any release decision
(e.g. what was left out).
