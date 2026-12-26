---
name: verify-supasafe
description: Install and use supasafe as a real user would and check that it works. Use it after any change of behavior, before a release and after publishing one.
---

# Verify supasafe as a user

Tests run the source code. This checks the product: the package that npm serves, installed in an
empty folder and used through its command.

## 1. Start

```bash
npm ci
npm run verify          # tests, types, lint, build and npm audit of what users install
```

It is ready when `npm run verify` ends with exit code 0. CI runs the same command. `npm audit`
needs the npm registry: without network it fails, and that is not a problem of the code.

## 2. Check

```bash
npm run check-package            # the package built from this copy
npm run check-package -- <x.y.z> # the version published on npm, after a release
```

It packs or downloads supasafe, installs it in a temporary folder and checks the version, the files
in the package, that nothing runs when it is installed, the exit codes, the three formats on the two
example projects and that no example secret is shown in full. It also checks that supasafe does not
modify the project or leave files behind, opens no connections and starts no program other than
`git ls-files`, and that what cannot be read is named. A file in `test/fixtures/` that is not in git, such as `.DS_Store`, makes it fail.

## 3. Use it for what changed

`check-package` only covers the example projects. For the change at hand, write a small project in a
temporary folder with obviously fake secrets and scan it with the installed command:

```bash
node dist/cli.js <folder>                  # what a person reads
node dist/cli.js <folder> --format json
node dist/cli.js <folder> --format sarif
echo $?                                    # 0 nothing serious, 1 critical or high, 2 it could not scan or found no files
```

Always try the case that must be reported, a similar one that must not, and one that supasafe
cannot read. A 100/100 is only right if everything was looked at or the report says what was not.
Never use a real project of another person or a real secret.

## 4. Evidence

- `check-package` prints the folder where it leaves the six reports, and deletes the rest.
- In the PR, write the commands and their result, never a report with a secret in it.
- Delete the temporary folders you made. Leave the evidence folder.

## 5. Map

| What it does                        | How to get there                       | What shows that it works                                                                           |
| ----------------------------------- | -------------------------------------- | -------------------------------------------------------------------------------------------------- |
| Finds exposed keys and passwords    | `src/rules/secrets/`, `supa-001`       | `vulnerable-vite-supabase`: SECRET-001 and SUPA-001, exit 1                                        |
| Finds tables without RLS            | `src/rules/supabase/supa-002`          | Same project: SUPA-002 in its migration                                                            |
| Stays quiet on a correct project    | All the rules                          | `clean-vite-supabase`: 100/100, exit 0                                                             |
| Masks secrets and gives a fixPrompt | `src/redact.ts`, `src/mask.ts`         | No example secret in full in any format; `Prompt to fix it`                                        |
| Says what it could not check        | `src/walker.ts`, `coverage`, `notices` | `test/not-looked-at.test.ts`; browser code with the Supabase SDK and no migrations: "Not verified" |
