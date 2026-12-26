import { TOOL_NAME, VERSION } from '../meta.js';
import type { Report } from './report.js';

export function renderJson(report: Report): string {
  const out = {
    tool: TOOL_NAME,
    version: VERSION,
    score: report.score,
    summary: report.summary,
    filesScanned: report.filesScanned,
    skippedFiles: report.skipped.length,
    skipped: report.skipped,
    notices: report.notices,
    coverage: report.coverage,
    // Flat list, one entry per location (handy for CI annotations).
    findings: report.issues.flatMap((issue) =>
      issue.findings.map((f) => ({
        ruleId: f.ruleId,
        severity: f.severity,
        title: issue.title,
        file: f.file,
        line: f.line,
        column: f.column,
        evidence: f.evidence,
        // Extra values used by the texts (provider, table, variable name...). Always masked.
        details: f.details,
      })),
    ),
    // One entry per rule, with the explanation and a single prompt covering every location.
    issues: report.issues.map((issue) => ({
      ruleId: issue.ruleId,
      severity: issue.severity,
      title: issue.title,
      locations: issue.findings.map((f) => `${f.file}:${f.line}`),
      explain: issue.explain,
      fix: issue.fix,
      fixPrompt: issue.fixPrompt,
    })),
  };
  return `${JSON.stringify(out, null, 2)}\n`;
}
