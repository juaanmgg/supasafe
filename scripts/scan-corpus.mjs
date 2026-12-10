#!/usr/bin/env node
// Runs `supasafe --json` on every app of a corpus folder and writes a summary:
// share of apps with findings, findings per rule, and a sample of findings to review by hand.
//
// Usage: npm run build && node scripts/scan-corpus.mjs [corpusDir] [outDir] [--sample 20] [--seed 42]
//          [--rule SECRET-002] [--baseline path/to/previous/summary.json]
//   --rule      take the review sample from this rule only
//   --per-rule  take a separate review sample of --sample findings from every rule
//   --no-models skip the "by model" table (for corpora whose folder names are not model-N)
//   --baseline  add a before/after comparison with a previous run
//   --reviews   manual verdicts file for the precision section (default: scripts/corpus-reviews.json)
//   corpusDir  folder whose sub-folders are apps (default: ~/supasafe-corpus/corpus/apps)
//   outDir     where results go (default: ~/supasafe-corpus/results)
//
// The corpus is untrusted data: this script only reads it through the scanner.
// It never installs, builds or runs anything from the apps.

import { execFile } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { clopperPearson } from './lib/stats.mjs';

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const CLI = join(REPO, 'dist', 'cli.js');
const CONCURRENCY = 8;
const TIMEOUT_MS = 60_000;

function parseArgs(argv) {
  const opts = {
    sample: 20,
    seed: 42,
    rule: undefined,
    perRule: false,
    noModels: false,
    baseline: undefined,
    reviews: join(REPO, 'scripts', 'corpus-reviews.json'),
    positional: [],
  };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--sample') opts.sample = Number(argv[++i]);
    else if (argv[i] === '--seed') opts.seed = Number(argv[++i]);
    else if (argv[i] === '--rule') opts.rule = argv[++i];
    else if (argv[i] === '--per-rule') opts.perRule = true;
    else if (argv[i] === '--no-models') opts.noModels = true;
    else if (argv[i] === '--baseline') opts.baseline = resolve(argv[++i]);
    else if (argv[i] === '--reviews') opts.reviews = resolve(argv[++i]);
    else opts.positional.push(argv[i]);
  }
  const [
    corpus = join(homedir(), 'supasafe-corpus', 'corpus', 'apps'),
    out = join(homedir(), 'supasafe-corpus', 'results'),
  ] = opts.positional;
  return { ...opts, corpus: resolve(corpus), out: resolve(out) };
}

/** Small deterministic PRNG (mulberry32) so the review sample is reproducible. */
function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function shuffle(items, rand) {
  const a = [...items];
  for (let i = a.length - 1; i > 0; i--) {
    const j = Math.floor(rand() * (i + 1));
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}

function scanApp(dir) {
  return new Promise((done) => {
    execFile(
      process.execPath,
      [CLI, dir, '--json'],
      { timeout: TIMEOUT_MS, maxBuffer: 64 * 1024 * 1024 },
      (err, stdout, stderr) => {
        // Exit code 1 only means "critical/high findings": the JSON is still valid.
        if (err && err.code !== 1) return done({ error: (stderr || err.message).trim() });
        try {
          done({ result: JSON.parse(stdout) });
        } catch (e) {
          done({ error: `invalid JSON: ${e.message}` });
        }
      },
    );
  });
}

async function mapLimit(items, limit, fn, onProgress) {
  const results = new Array(items.length);
  let next = 0;
  let finished = 0;
  async function worker() {
    while (next < items.length) {
      const i = next++;
      results[i] = await fn(items[i]);
      onProgress(++finished, items.length);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return results;
}

const pct = (n, total) => (total === 0 ? '0.0%' : `${((100 * n) / total).toFixed(1)}%`);
const modelOf = (app) => app.replace(/-\d+$/, '');
const mdCell = (s) =>
  String(s ?? '')
    .replace(/\|/g, '\\|')
    .replace(/\n/g, ' ');

/** Picks `size` findings spread across rules (round-robin), shuffled with a fixed seed. */
function pickSample(findings, size, seed) {
  const rand = rng(seed);
  const byRule = new Map();
  for (const f of shuffle(findings, rand)) {
    if (!byRule.has(f.ruleId)) byRule.set(f.ruleId, []);
    byRule.get(f.ruleId).push(f);
  }
  const queues = [...byRule.values()];
  const sample = [];
  while (sample.length < size && queues.some((q) => q.length > 0)) {
    for (const q of queues) if (q.length > 0 && sample.length < size) sample.push(q.shift());
  }
  return sample;
}

/** Short, safe summary of a finding's details (they never contain unmasked secrets). */
function describeDetails(details = {}) {
  const keep = ['name', 'kind', 'strength', 'length', 'provider', 'table', 'runsIn'];
  return keep
    .filter((k) => details[k] !== undefined)
    .map((k) => `${k}=${details[k]}`)
    .join(', ');
}

/** "critical 300, high 217" (only the severities that occur). */
function severityMix(bySeverity) {
  return Object.entries(bySeverity)
    .filter(([, n]) => n > 0)
    .map(([sv, n]) => `${sv} ${n}`)
    .join(', ');
}

const pct1 = (x) => `${(100 * x).toFixed(1)}%`;

/** Precision measured by hand on random samples, with exact 95% Clopper-Pearson intervals. */
function precisionSection(reviewsPath) {
  const lines = ['## Hand-reviewed precision', ''];
  if (!existsSync(reviewsPath)) {
    return [...lines, `No reviews file at \`${reviewsPath}\`.`];
  }
  const { reviews = [] } = JSON.parse(readFileSync(reviewsPath, 'utf8'));
  if (reviews.length === 0) return [...lines, 'No rule has been reviewed by hand yet.'];
  lines.push(
    'Precision = true positives / findings reviewed. The interval is the exact 95% binomial ' +
      '(Clopper-Pearson) interval: with small samples it is wide on purpose.',
    '',
    '| Rule | Reviewed | True positives | Precision | 95% CI (Clopper-Pearson) | Date | Sample |',
    '| --- | ---: | ---: | ---: | --- | --- | --- |',
  );
  for (const r of reviews) {
    const { lower, upper } = clopperPearson(r.truePositives, r.reviewed);
    lines.push(
      `| ${r.ruleId} | ${r.reviewed} | ${r.truePositives} | ${r.truePositives}/${r.reviewed} = ${pct1(r.truePositives / r.reviewed)} | ${pct1(lower)} – ${pct1(upper)} | ${r.date ?? ''} | ${mdCell(r.sample ?? '')} |`,
    );
  }
  return lines;
}

/** Before/after table against a previous summary.json. */
const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low'];
/** Coverage messages used as keys by summaries written before coverage was grouped by key. */
const LEGACY_COVERAGE = [[/^RLS not verified: no SQL migrations/, 'SUPA-002 no-sql-migrations']];

function compareWithBaseline(current, baselinePath) {
  const before = JSON.parse(readFileSync(baselinePath, 'utf8'));
  const rulesOf = (s) => new Map(s.rules.map((r) => [r.ruleId, r]));
  const b = rulesOf(before);
  const a = rulesOf(current);
  const delta = (x, y) => {
    const d = y - x;
    return d === 0 ? '0' : d > 0 ? `+${d}` : `${d}`;
  };
  const lines = [
    `## Comparison with baseline`,
    '',
    `Baseline: \`${baselinePath}\` (${before.appsScanned} apps) · now: ${current.appsScanned} apps`,
    '',
    '| Metric | Before | After | Change |',
    '| --- | ---: | ---: | ---: |',
    `| Apps with findings | ${before.appsWithFindings} (${before.appsWithFindingsPct}) | ${current.appsWithFindings} (${current.appsWithFindingsPct}) | ${delta(before.appsWithFindings, current.appsWithFindings)} |`,
    `| Apps with critical/high | ${before.appsWithCriticalOrHigh} (${before.appsWithCriticalOrHighPct}) | ${current.appsWithCriticalOrHigh} (${current.appsWithCriticalOrHighPct}) | ${delta(before.appsWithCriticalOrHigh, current.appsWithCriticalOrHigh)} |`,
    `| Total findings | ${before.findingsTotal} | ${current.findingsTotal} | ${delta(before.findingsTotal, current.findingsTotal)} |`,
    `| Average score | ${before.averageScore} | ${current.averageScore} | |`,
    '',
    '| Rule | Findings before | Findings after | Apps before | Apps after |',
    '| --- | ---: | ---: | ---: | ---: |',
  ];
  for (const id of [...new Set([...b.keys(), ...a.keys()])].sort()) {
    const x = b.get(id);
    const y = a.get(id);
    lines.push(
      `| ${id} | ${x?.findings ?? 0} | ${y?.findings ?? 0} | ${x?.apps ?? 0} | ${y?.apps ?? 0} |`,
    );
  }

  const mix = (r) =>
    r
      ? SEVERITY_ORDER.filter((sv) => r.bySeverity?.[sv])
          .map((sv) => `${sv} ${r.bySeverity[sv]}`)
          .join(', ') || '—'
      : '—';
  lines.push('', '| Rule | Severity mix before | Severity mix after |', '| --- | --- | --- |');
  for (const id of [...new Set([...b.keys(), ...a.keys()])].sort()) {
    lines.push(`| ${id} | ${mix(b.get(id))} | ${mix(a.get(id))} |`);
  }
  lines.push('', '| Worst severity per app | Apps before | Apps after |', '| --- | ---: | ---: |');
  for (const sv of [...SEVERITY_ORDER, 'none']) {
    lines.push(
      `| ${sv} | ${before.appsByWorstSeverity?.[sv] ?? '?'} | ${current.appsByWorstSeverity?.[sv] ?? '?'} |`,
    );
  }

  const coverageApps = (s) => {
    const out = new Map();
    for (const [k, v] of Object.entries(s.coverage ?? {})) {
      // Older summaries keyed coverage by message and stored a plain count.
      const id = typeof v === 'number' ? (LEGACY_COVERAGE.find(([re]) => re.test(k))?.[1] ?? k) : k;
      out.set(id, typeof v === 'number' ? v : v.apps);
    }
    return out;
  };
  const cb = coverageApps(before);
  const ca = coverageApps(current);
  lines.push('', '| Coverage note | Apps before | Apps after |', '| --- | ---: | ---: |');
  for (const id of [...new Set([...cb.keys(), ...ca.keys()])].sort()) {
    lines.push(`| ${mdCell(id)} | ${cb.get(id) ?? 0} | ${ca.get(id) ?? 0} |`);
  }
  return lines;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (!existsSync(CLI)) {
    console.error(`Missing ${CLI}. Run "npm run build" first.`);
    process.exit(2);
  }
  if (!existsSync(opts.corpus)) {
    console.error(`Corpus folder not found: ${opts.corpus}`);
    process.exit(2);
  }

  const apps = readdirSync(opts.corpus)
    .filter((name) => statSync(join(opts.corpus, name)).isDirectory())
    .sort();
  console.error(`Scanning ${apps.length} apps from ${opts.corpus} ...`);

  const scans = await mapLimit(
    apps,
    CONCURRENCY,
    (app) => scanApp(join(opts.corpus, app)),
    (n, total) => {
      if (n % 50 === 0 || n === total) console.error(`  ${n}/${total}`);
    },
  );

  // ---- aggregate
  const rawDir = join(opts.out, 'raw');
  mkdirSync(rawDir, { recursive: true });

  const errors = [];
  const allFindings = [];
  const perRule = new Map(); // ruleId -> { severity, title, findings, apps:Set }
  const coverage = new Map(); // 'RULE key' -> { apps, items, message }
  const perModel = new Map(); // model -> { apps, withFindings }
  let appsWithFindings = 0;
  let appsBlocking = 0;
  let scoreSum = 0;
  let scanned = 0;
  const SEVERITIES = ['critical', 'high', 'medium', 'low'];
  const zeroes = () => Object.fromEntries(SEVERITIES.map((sv) => [sv, 0]));
  const findingsBySeverity = zeroes();
  const appsByWorstSeverity = { ...zeroes(), none: 0 };
  const scoreBuckets = { 100: 0, '70-99': 0, '41-69': 0, '0-40': 0 };

  apps.forEach((app, i) => {
    const { result, error } = scans[i];
    const model = modelOf(app);
    if (!perModel.has(model)) perModel.set(model, { apps: 0, withFindings: 0 });
    const m = perModel.get(model);

    if (error) {
      errors.push({ app, error });
      return;
    }
    writeFileSync(join(rawDir, `${app}.json`), JSON.stringify(result, null, 2));
    scanned++;
    m.apps++;
    scoreSum += result.score;
    const sc = result.score;
    scoreBuckets[sc === 100 ? '100' : sc >= 70 ? '70-99' : sc > 40 ? '41-69' : '0-40']++;
    const worst = SEVERITIES.find((sv) => result.summary[sv] > 0) ?? 'none';
    appsByWorstSeverity[worst]++;
    if (result.findings.length > 0) {
      appsWithFindings++;
      m.withFindings++;
    }
    if (result.summary.critical + result.summary.high > 0) appsBlocking++;
    for (const c of result.coverage) {
      // Group by rule and key: messages can list app-specific items (e.g. table names).
      const id = `${c.ruleId} ${c.key}`;
      const entry = coverage.get(id) ?? { apps: 0, items: 0, message: c.details ? '' : c.message };
      entry.apps++;
      entry.items += Object.values(c.details ?? {}).reduce((n, v) => n + v.split(', ').length, 0);
      coverage.set(id, entry);
    }
    for (const f of result.findings) {
      allFindings.push({ app, ...f });
      findingsBySeverity[f.severity]++;
      if (!perRule.has(f.ruleId)) {
        perRule.set(f.ruleId, {
          title: f.title,
          findings: 0,
          bySeverity: zeroes(),
          appsBySeverity: {},
          apps: new Set(),
        });
      }
      const r = perRule.get(f.ruleId);
      r.findings++;
      r.bySeverity[f.severity]++;
      r.apps.add(app);
      (r.appsBySeverity[f.severity] ??= new Set()).add(app);
    }
  });

  const sampleFrom = opts.rule ? allFindings.filter((f) => f.ruleId === opts.rule) : allFindings;
  const sample = pickSample(sampleFrom, opts.sample, opts.seed);
  // --per-rule: one independent sample per rule, all with the same seed.
  const samplesByRule = opts.perRule
    ? [...perRule.keys()].sort().map((id) => {
        const pool = allFindings.filter((f) => f.ruleId === id);
        return { ruleId: id, total: pool.length, sample: pickSample(pool, opts.sample, opts.seed) };
      })
    : [];

  // ---- write summary.json
  const summary = {
    corpus: opts.corpus,
    appsTotal: apps.length,
    appsScanned: scanned,
    errors,
    appsWithFindings,
    appsWithFindingsPct: pct(appsWithFindings, scanned),
    appsWithCriticalOrHigh: appsBlocking,
    appsWithCriticalOrHighPct: pct(appsBlocking, scanned),
    averageScore: scanned ? Math.round((10 * scoreSum) / scanned) / 10 : null,
    findingsTotal: allFindings.length,
    findingsBySeverity,
    appsByWorstSeverity,
    scoreBuckets,
    rules: [...perRule].map(([ruleId, r]) => ({
      ruleId,
      bySeverity: r.bySeverity,
      title: r.title,
      findings: r.findings,
      apps: r.apps.size,
      appsPct: pct(r.apps.size, scanned),
    })),
    coverage: Object.fromEntries(coverage),
    models: Object.fromEntries(
      [...perModel]
        .sort()
        .map(([k, v]) => [k, { ...v, withFindingsPct: pct(v.withFindings, v.apps) }]),
    ),
    appsByRuleAndSeverity: Object.fromEntries(
      [...perRule].map(([id, r]) => [
        id,
        Object.fromEntries(Object.entries(r.appsBySeverity).map(([sv, set]) => [sv, set.size])),
      ]),
    ),
    reviewSamplesByRule: samplesByRule.map(({ ruleId, total, sample: smp }) => ({
      ruleId,
      total,
      sample: smp.map((f) => ({
        app: f.app,
        location: `${f.file}:${f.line}`,
        severity: f.severity,
        evidence: f.evidence,
        details: f.details,
      })),
    })),
    reviewSample: sample.map((f) => ({
      app: f.app,
      ruleId: f.ruleId,
      location: `${f.file}:${f.line}`,
      path: join(opts.corpus, f.app, f.file),
      evidence: f.evidence,
      details: f.details,
    })),
  };
  writeFileSync(join(opts.out, 'summary.json'), JSON.stringify(summary, null, 2));

  // ---- write summary.md
  const md = [];
  md.push('# supasafe corpus run', '');
  md.push(`- Corpus: \`${opts.corpus}\``);
  md.push(
    `- Apps scanned: **${scanned}** of ${apps.length}${errors.length ? ` (${errors.length} errors)` : ''}`,
  );
  md.push(
    `- Apps with at least one finding: **${appsWithFindings} (${summary.appsWithFindingsPct})**`,
  );
  md.push(
    `- Apps with critical/high findings: **${appsBlocking} (${summary.appsWithCriticalOrHighPct})**`,
  );
  md.push(
    `- Total findings: **${allFindings.length}** · average score: ${summary.averageScore}`,
    '',
  );

  md.push(
    '## Findings per rule',
    '',
    '| Rule | Severity | Findings | Apps | % of apps |',
    '| --- | --- | ---: | ---: | ---: |',
  );
  for (const r of summary.rules)
    md.push(
      `| ${r.ruleId} ${mdCell(r.title)} | ${severityMix(r.bySeverity)} | ${r.findings} | ${r.apps} | ${r.appsPct} |`,
    );
  if (summary.rules.length === 0) md.push('| (none) | | 0 | 0 | 0.0% |');
  md.push('');

  md.push(
    '## Severity distribution',
    '',
    '| Severity | Findings | % of findings | Apps whose worst finding is this | % of apps |',
    '| --- | ---: | ---: | ---: | ---: |',
  );
  for (const sv of [...SEVERITIES, 'none']) {
    const n = findingsBySeverity[sv];
    md.push(
      `| ${sv} | ${n ?? '—'} | ${n === undefined ? '—' : pct(n, allFindings.length)} | ${appsByWorstSeverity[sv]} | ${pct(appsByWorstSeverity[sv], scanned)} |`,
    );
  }
  md.push('', '| Score | Apps | % of apps |', '| --- | ---: | ---: |');
  for (const [bucket, n] of Object.entries(scoreBuckets)) {
    md.push(`| ${bucket} | ${n} | ${pct(n, scanned)} |`);
  }
  md.push('');

  md.push(
    '## Apps with findings, by rule and severity',
    '',
    '| Rule | Severity | Apps | % of apps |',
    '| --- | --- | ---: | ---: |',
  );
  for (const [id, r] of [...perRule].sort()) {
    for (const sv of SEVERITIES) {
      const n = r.appsBySeverity[sv]?.size ?? 0;
      if (n > 0) md.push(`| ${id} | ${sv} | ${n} | ${pct(n, scanned)} |`);
    }
    md.push(`| ${id} | any | ${r.apps.size} | ${pct(r.apps.size, scanned)} |`);
  }
  md.push('');

  md.push(...precisionSection(opts.reviews), '');

  if (coverage.size > 0) {
    md.push(
      '## Not verified (coverage notes)',
      '',
      '| Note | Apps | % of apps | Items listed (e.g. tables) |',
      '| --- | ---: | ---: | ---: |',
    );
    for (const [id, c] of [...coverage].sort()) {
      const label = c.message ? `${id}: ${c.message}` : id;
      md.push(`| ${mdCell(label)} | ${c.apps} | ${pct(c.apps, scanned)} | ${c.items || ''} |`);
    }
    md.push('');
  }

  if (!opts.noModels) {
    md.push(
      '## By model',
      '',
      '| Model | Apps | With findings | % |',
      '| --- | ---: | ---: | ---: |',
    );
    for (const [model, v] of Object.entries(summary.models))
      md.push(`| ${model} | ${v.apps} | ${v.withFindings} | ${v.withFindingsPct} |`);
    md.push('');
  }

  if (opts.baseline) md.push(...compareWithBaseline(summary, opts.baseline), '');

  for (const { ruleId, total, sample: smp } of samplesByRule) {
    md.push(
      `## Review sample: ${ruleId} (${smp.length} of ${total} findings, seed ${opts.seed})`,
      '',
      '| # | App | Location | Severity | Evidence | Details | Real? |',
      '| ---: | --- | --- | --- | --- | --- | --- |',
    );
    smp.forEach((f, k) =>
      md.push(
        `| ${k + 1} | ${f.app} | \`${mdCell(f.file)}:${f.line}\` | ${f.severity} | \`${mdCell(f.evidence)}\` | ${mdCell(describeDetails(f.details))} | |`,
      ),
    );
    md.push('');
  }

  if (!opts.perRule) {
    md.push(
      `## Review sample (${sample.length} of ${sampleFrom.length} findings${opts.rule ? ` of ${opts.rule}` : ''}, seed ${opts.seed})`,
      '',
      'Mark each one as a real issue or a false positive. Evidence is already masked by supasafe.',
      '',
      '| # | App | Rule | Location | Evidence | Details | Real? |',
      '| ---: | --- | --- | --- | --- | --- | --- |',
    );
    sample.forEach((f, i) =>
      md.push(
        `| ${i + 1} | ${f.app} | ${f.ruleId} | \`${mdCell(f.file)}:${f.line}\` | \`${mdCell(f.evidence)}\` | ${mdCell(describeDetails(f.details))} | |`,
      ),
    );
    md.push('');
  }

  if (errors.length > 0) {
    md.push('## Errors', '');
    for (const e of errors) md.push(`- ${e.app}: ${mdCell(e.error)}`);
    md.push('');
  }
  writeFileSync(join(opts.out, 'summary.md'), md.join('\n'));

  console.error(
    `\nWrote ${join(opts.out, 'summary.md')} and summary.json (raw results in ${rawDir})`,
  );
  console.log(md.join('\n'));
}

await main();
