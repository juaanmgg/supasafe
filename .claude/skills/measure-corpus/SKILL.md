---
name: measure-corpus
description: Measure with the corpus of real apps whether a supasafe rule detects well or gives false positives, and review a sample by hand. Use it after changing a rule or before a release.
---

# Measure with the corpus

The corpus is **third-party** code. These rules are not negotiable:

- It lives outside the repo, on Juan's Windows PC: `C:\Users\merga\Documents\supasafe-corpus` (500
  "vibe-coded" apps) and `C:\Users\merga\Documents\supasafe-corpus-lovable` (297 public Lovable +
  Supabase repos). Both were copied from the Mac on 2026-12-10 with their earlier `results-*`.
- It is only read with the supasafe CLI. **Nothing** from the corpus is ever installed, built or run.
- It is never copied to the repo, the cloud or a thread. Apps, repos and paths are not cited by name.
- Never test whether a found key works.
- The `*.private.*` files (e.g. `repos.private.json`) never leave their folder.

That's why the measurement **always runs on Juan's PC**, never in the cloud.
Only aggregated figures are received in the cloud.

## 1. Prepare

```powershell
cd C:\Users\merga\Documents\supasafe
git fetch origin; git checkout <branch-of-the-change>
npm ci
$c = 'C:\Users\merga\Documents'
```

Pick a **new seed** (don't reuse one from a previous review, so the rule isn't tuned to an
already-seen sample). The used ones are in `scripts/corpus-reviews.json` and in the existing
`results-*` folders.

## 2. Scan

One results folder per measurement: `results-<version>[-fixN]`. `--baseline` compares with the
previous measurement.

```powershell
# "Vibe-coded" corpus
npm run corpus -- "$c\supasafe-corpus\corpus\apps" "$c\supasafe-corpus\results-<version>" `
  --seed <N> --per-rule --baseline "$c\supasafe-corpus\results-<previous>\summary.json"

# Lovable corpus (its folders aren't named model-N)
npm run corpus -- "$c\supasafe-corpus-lovable\apps" "$c\supasafe-corpus-lovable\results-<version>" `
  --seed <N> --per-rule --no-models --baseline "$c\supasafe-corpus-lovable\results-<previous>\summary.json"
```

Check the real paths with `ls` first; if there is no previous measurement, drop `--baseline`.
If an app shows up as an error ("Command failed") on the first pass, scan again: on Windows the
first cold read of a big app can go over the time limit.
If only one rule changed, `--rule <ID>` draws the sample for that rule.

## 3. Review by hand

- For each rule touched, create `review-<rule>-seed<N>.md` inside the results folder (not in the
  repo), with a table: finding, file:line (from the corpus, it stays on the PC), verdict
  `TP`/`FP`, correct severity?, note.
- Look at each finding in its context (a few lines around it). When in doubt, it's an FP.
- Also review what **disappeared** compared with the baseline: if they were TPs, it's a regression.

## 4. Record and report

- If the review is new, add an entry to `scripts/corpus-reviews.json` (numbers only: rule,
  reviewed, TP, date, description of the sample without names).
- In the PR and the thread, only aggregated figures, always with the sample: "SUPA-002: 33 apps of
  297 (11.1%); precision 18/20, seed 51". Never names of apps, repos or code snippets.
- The public README figures count only critical+high.
- If you find a fixable FP, turn it into a negative test with made-up data (never copied from the
  corpus) and use the `new-rule` skill.
