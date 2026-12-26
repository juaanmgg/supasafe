import { HOMEPAGE, TOOL_NAME, VERSION } from '../meta.js';
import type { Lang, Severity } from '../types.js';
import type { Report } from './report.js';

/** SARIF 2.1.0 (OASIS standard), the format read by GitHub code scanning and most CI tools. */
export const SARIF_SCHEMA =
  'https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json';

const LEVEL: Record<Severity, 'error' | 'warning' | 'note'> = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'note',
};

/** 0-10 score that GitHub code scanning uses to label security alerts (critical >= 9, high >= 7). */
const SECURITY_SEVERITY: Record<Severity, string> = {
  critical: '9.5',
  high: '8.0',
  medium: '5.5',
  low: '2.0',
};

const PROMPT_LABEL: Record<Lang, string> = {
  en: 'Prompt to fix it (paste it into Claude, Lovable, Cursor...)',
};

/** A fence longer than any run of backticks or tildes in the text, so it cannot be closed early. */
function fenced(text: string, lang = 'text'): string {
  const longest = Math.max(2, ...[...text.matchAll(/~+/g)].map((m) => m[0].length));
  const fence = '~'.repeat(longest + 1);
  return `${fence}${lang}\n${text}\n${fence}`;
}

/** A text of the report inside Markdown: the names in it cannot become links or styles. */
const asMarkdown = (text: string) =>
  text.replace(/[\\`*_[\]<>|~]/g, '\\$&').replace(/www\./gi, (w) => `${w.slice(0, 3)}\\.`);
/** The same for a text that has no web address of ours. */
const withoutLinks = (text: string) => asMarkdown(text).replaceAll('://', '\\://');

/**
 * Renders the report as SARIF 2.1.0. Every text comes from the report, whose evidence and
 * prompts are already masked, so no secret is ever written in full here either.
 */
export function renderSarif(report: Report, lang: Lang): string {
  const rules = report.issues.map((issue) => ({
    id: issue.ruleId,
    shortDescription: { text: issue.title },
    fullDescription: { text: issue.explain },
    help: {
      text: issue.fix,
      markdown: `${asMarkdown(issue.fix)}\n\n**${PROMPT_LABEL[lang]}**\n\n${fenced(issue.fixPrompt)}`,
    },
    defaultConfiguration: { level: LEVEL[issue.severity] },
    properties: {
      tags: ['security'],
      severity: issue.severity,
      'security-severity': SECURITY_SEVERITY[issue.severity],
    },
  }));

  const results = report.issues.flatMap((issue, ruleIndex) =>
    issue.findings.map((f) => ({
      ruleId: f.ruleId,
      ruleIndex,
      level: LEVEL[f.severity],
      message: { text: issue.title },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: encodeURI(f.file), uriBaseId: '%SRCROOT%' },
            region: {
              startLine: f.line,
              ...(f.column !== undefined && { startColumn: f.column }),
              ...(f.evidence && { snippet: { text: f.evidence } }),
            },
          },
        },
      ],
      properties: { severity: f.severity, ...(f.details && { details: f.details }) },
    })),
  );

  const sarif = {
    $schema: SARIF_SCHEMA,
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: TOOL_NAME,
            version: VERSION,
            semanticVersion: VERSION,
            ...(HOMEPAGE && { informationUri: HOMEPAGE }),
            rules,
          },
        },
        // Columns are counted like JavaScript strings do.
        columnKind: 'utf16CodeUnits',
        invocations: [
          {
            executionSuccessful: true,
            // What was not looked at, and what the rules could not verify (e.g. RLS without SQL
            // migrations).
            toolExecutionNotifications: [
              ...report.notices.map((n) => ({
                level: 'warning',
                message: { text: n.message },
                ...(n.files.length > 0 && {
                  locations: n.files.map((f) => ({
                    physicalLocation: {
                      artifactLocation: { uri: encodeURI(f), uriBaseId: '%SRCROOT%' },
                    },
                  })),
                }),
              })),
              ...report.coverage.map((c) => ({
                level: 'warning',
                message: {
                  text: c.message,
                  ...(c.check && {
                    markdown: `${withoutLinks(c.message)}\n\n${fenced(c.check, 'sql')}`,
                  }),
                },
                associatedRule: { id: c.ruleId },
              })),
            ],
          },
        ],
        results,
        properties: {
          score: report.score,
          summary: report.summary,
          filesScanned: report.filesScanned,
          skippedFiles: report.skipped.length,
        },
      },
    ],
  };
  return `${JSON.stringify(sarif, null, 2)}\n`;
}
