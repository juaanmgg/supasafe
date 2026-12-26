import { resolve } from 'node:path';
import type { CoverageNote, Finding, Rule, ScanNotice, Severity } from './types.js';
import { SEVERITIES } from './types.js';
import { createRedactor } from './redact.js';
import { isWorthNaming, walk, type WalkResult } from './walker.js';
import { rules as defaultRules } from './rules/index.js';

export interface ScanFinding extends Finding {
  severity: Severity;
}

export interface ScanResult {
  root: string;
  filesScanned: number;
  skipped: WalkResult['skipped'];
  findings: ScanFinding[];
  coverage: CoverageNote[];
  /** What was not looked at and could have had something to report. */
  notices: ScanNotice[];
  rules: Rule[];
}

const severityRank = (s: Severity) => SEVERITIES.indexOf(s);

const REASONS = ['unreadable', 'link', 'too-large', 'binary'] as const;

function noticesOf(walked: WalkResult): ScanNotice[] {
  const named = walked.skipped.filter(isWorthNaming);
  const notices: ScanNotice[] = REASONS.map((key) => ({
    key,
    files: named.filter((s) => s.reason === key).map((s) => s.path),
  }));
  return [
    ...notices.filter((n) => n.files.length > 0),
    ...(walked.gitFailed
      ? [{ key: 'git-failed' as const, files: walked.ignoredEnvFiles.map((f) => f.path) }]
      : []),
  ];
}

export async function scan(path: string, rules: Rule[] = defaultRules): Promise<ScanResult> {
  const root = resolve(path);
  const walked = await walk(root);
  const { files, ignoredEnvFiles } = walked;

  const redact = createRedactor(rules);
  const skipped = walked.skipped.map((s) => ({ ...s, path: redact.path(s.path) }));
  const notices = noticesOf(walked).map((n) => ({ ...n, files: n.files.map(redact.path) }));
  const linesOf = new Map([...files, ...ignoredEnvFiles].map((f) => [f.path, f.lines]));

  const findings: ScanFinding[] = [];
  const coverage: CoverageNote[] = [];
  for (const rule of rules) {
    const result = rule.check({
      root,
      files: files.filter(rule.appliesTo),
      allFiles: files,
      ignoredEnvFiles,
    });
    for (const f of result.findings) {
      // A finding can lower the rule's severity, never raise it.
      const severity =
        f.severity && severityRank(f.severity) > severityRank(rule.severity)
          ? f.severity
          : rule.severity;
      findings.push(redact.finding({ ...f, severity }, linesOf.get(f.file)?.[f.line - 1]));
    }
    coverage.push(...(result.coverage ?? []).map(redact.coverage));
  }

  findings.sort(
    (a, b) =>
      severityRank(a.severity) - severityRank(b.severity) ||
      a.ruleId.localeCompare(b.ruleId) ||
      a.file.localeCompare(b.file) ||
      a.line - b.line,
  );

  return { root, filesScanned: files.length, skipped, findings, coverage, notices, rules };
}
