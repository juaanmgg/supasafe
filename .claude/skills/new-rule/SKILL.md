---
name: new-rule
description: Add a new rule to supasafe or change what an existing one detects (false positive, severity, new case). Use it for any change in src/rules/.
---

# Add or change a rule

Before starting, read `CLAUDE.md` (principles, architecture and severity conventions) and
`docs/decisions.md`. If the change contradicts a decision there, stop and ask.

## 0. Is a plan needed?

- **Small fix** (a false positive, a new case for an existing rule, a text): go straight to step 1.
- **New rule or change of default severity**: it's a product decision. Before writing code, propose
  in the thread what it will detect, what it won't, the maximum severity and the cases that lower
  the severity (tests, docs, local `.env`, localhost), and wait for Juan's go-ahead.

## 1. Test first

- File: `test/rules/<lowercase-id>.test.ts` (e.g. `test/rules/supa-002.test.ts`).
- Helpers in `test/helpers/`:
  - `source.ts` → `runRule(rule, { 'path/file.ts': '...' })` for in-memory files.
  - `tmp-project.ts` → temporary project on disk, when `.gitignore`, `.env` or git matter.
  - `realistic.ts` → `realisticValue(n)` for a value that looks real without writing one in the repo.
- Write the real case that motivates the change and check that it **fails** before touching the rule.
- Always positives **and** negatives. For a false positive, the negative test is the case that was
  failing; add a close positive that shows the rule still detects the real thing.
- Obviously fake test keys (`sk-ant-FAKE-TEST-0000…`) or ones generated with `realisticValue`.
  Never a real-looking key written in the repo.
- Also check the severity of each finding, not just that it exists.

## 2. Implementation

- One rule per file: `src/rules/<category>/<id>-<name>.ts` (e.g.
  `src/rules/secrets/secret-004-private-keys.ts`). Use an existing rule as a model.
- The `Rule` interface in `src/types.ts` rules. The rule's `severity` is the maximum; each
  `Finding.severity` can be lower, never higher.
- Reuse `src/rules/shared/` before writing new heuristics: `test-or-doc.ts`, `client-files.ts`,
  `env-files.ts`, `local-hosts.ts`, `prompt.ts`.
- `evidence` always masked with `src/mask.ts`.
- New rule: register it in `src/rules/index.ts`.

## 3. Texts (English)

- `text.en`: `title`, `explain`, `fix(findings)` and `fixPrompt(findings)`.
- Plain language, no jargon: the reader doesn't know what RLS is. If you use a technical term,
  explain it in the same sentence.
- `fixPrompt`: a single prompt ready to paste into Claude/Lovable that covers every location.
  **Never** an unmasked secret inside. If the key is already exposed, the prompt asks to rotate it.
- If something can't be verified, say so ("probably") or use a `CoverageNote`.

## 4. Checks

```bash
npm test && npm run typecheck && npm run lint
```

If lint fails only on formatting, run `npm run format` and run `npm run lint` again.

## 5. CHANGELOG and documentation

- If what it detects or its severity changes: an entry under `## [Unreleased]` in `CHANGELOG.md`, in
  English, Keep a Changelog format (`### Added` for a new rule, `### Changed` for severity,
  `### Fixed` for false positives). Start with the id in bold: `- **SUPA-002** ...`.
- New rule: add it to "Current rules" in `CLAUDE.md`, to the "What it checks" table and to "Rule
  details" in `README.md`. If it was in "Unimplemented ideas", remove it from there.
- If a product decision was made (severity, what is deliberately not detected): one line in
  `docs/decisions.md`.

## 6. Measure (if the rule is new or the change is big)

Use the `measure-corpus` skill. It runs on Juan's PC; only aggregated figures go in the PR.

## 7. PR

- One commit per step, in English: `feat(rules): SECRET-005 ...`, `fix(rules): SUPA-002 ...`.
- Fill in `.github/pull_request_template.md`. Under "Detection impact", say what it now detects that
  it didn't before and what it stops detecting.
- Before asking for review: green CI and `/code-review` on the diff.

## Mistakes already fixed (add new ones here)

- Ignoring findings in tests and docs hid real keys pasted in a README: they drop to medium, and a
  value that looks real keeps its severity.
- A made-up `service_role` JWT is not a key: SUPA-001 only counts tokens issued by Supabase, with a
  project and a full signature.
- SQL text inside a double-quoted name (a policy called `"Users can create table rows"`) is not a
  statement: SUPA-002 skips matches inside quoted names (`quotedRanges` of `prepareSql`).
