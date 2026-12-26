import { relative } from 'node:path';
import { createColors } from 'picocolors';
import { messages } from '../i18n/index.js';
import { TOOL_NAME, VERSION } from '../meta.js';
import type { Lang, Severity } from '../types.js';
import { NOT_IN_GIT, SEVERITIES } from '../types.js';
import type { Report } from './report.js';

export interface PrettyOptions {
  lang: Lang;
  color: boolean;
  width?: number;
  cwd?: string;
}

/**
 * Word-wraps `text` to `width` columns, prefixing every line with `indent`.
 * Paragraphs that start with "1. " or "- " get a hanging indent so steps stay readable.
 */
export function wrap(text: string, width: number, indent = ''): string[] {
  const out: string[] = [];
  for (const paragraph of text.split('\n')) {
    const step = /^(?:\d+\.|-)\s/.exec(paragraph)?.[0];
    const rest = indent + (step ? ' '.repeat(step.length) : '');
    const max = Math.max(20, width - indent.length);
    let line = '';
    let current = indent;
    for (const word of paragraph.split(/\s+/).filter(Boolean)) {
      if (line && current.length + line.length + 1 + word.length > max + indent.length) {
        out.push(current + line);
        current = rest;
        line = word;
      } else {
        line = line ? `${line} ${word}` : word;
      }
    }
    out.push(current + line);
  }
  return out;
}

/** "1. Do this. 2. Do that." -> one step per line. */
const splitSteps = (text: string) => text.replace(/\s+(?=\d+\.\s)/g, '\n');

export function renderPretty(report: Report, opts: PrettyOptions): string {
  const c = createColors(opts.color);
  const m = messages(opts.lang);
  const width = Math.min(opts.width ?? 80, 100);
  const sevColor: Record<Severity, (s: string) => string> = {
    critical: (s) => c.bold(c.bgRed(c.white(s))),
    high: (s) => c.bold(c.red(s)),
    medium: (s) => c.yellow(s),
    low: (s) => c.dim(s),
  };
  const lines: string[] = [];
  const push = (...l: string[]) => lines.push(...l);

  // Header
  const shownPath = relative(opts.cwd ?? process.cwd(), report.root) || '.';
  let header = `${c.bold(TOOL_NAME)} v${VERSION} · ${m.scanned(report.filesScanned, shownPath)}`;
  if (report.skipped.length > 0) header += c.dim(` · ${m.skipped(report.skipped.length)}`);
  push('', header, '');

  // Score + summary, with what could not be verified right next to it
  const scoreColor = report.score >= 80 ? c.green : report.score >= 50 ? c.yellow : c.red;
  const summary = SEVERITIES.map((s) => {
    const label = m.severityCount(report.summary[s], s);
    return report.summary[s] > 0 ? sevColor[s](label) : c.dim(label);
  }).join(c.dim(' · '));
  push(`  ${m.score} ${c.bold(scoreColor(`${report.score}/100`))}   ${summary}`);
  const bullet = (text: string) =>
    wrap(text, width, '    • ').map((l, i) => (i === 0 ? l : l.replace('    • ', '      ')));
  if (report.notices.length > 0) {
    push('', `  ${c.yellow(`⚠ ${m.notLookedAt}`)}`);
    for (const notice of report.notices) push(...bullet(notice.message));
  }
  const isPending = (note: { key: string }) => note.key === NOT_IN_GIT;
  const pending = report.coverage.filter(isPending);
  if (pending.length > 0) {
    push('', `  ${c.yellow(`⚠ ${m.notInGit}`)}`);
    for (const note of pending) push(...bullet(`${note.ruleId}  ${note.message}`));
  }
  const unverified = report.coverage.filter((n) => !isPending(n));
  if (unverified.length > 0) {
    push('', `  ${c.yellow(`⚠ ${m.notVerified}`)}`);
    const shown = new Set<string>();
    for (const note of unverified) {
      push(...bullet(`${note.ruleId}  ${note.message}`));
      // The check is code to copy: printed line by line, never re-wrapped, and only once.
      if (note.check && !shown.has(note.check)) {
        shown.add(note.check);
        push('', `      ${c.bold(m.checkIt)}`);
        push(...note.check.split('\n').map((l) => c.magenta(`      ${l}`)));
      }
    }
  }

  if (report.issues.length === 0) {
    push('', `  ${c.green('✔')} ${m.noFindings}`, '', c.dim(`  ${m.footerOk}`), '');
    return lines.join('\n');
  }

  for (const issue of report.issues) {
    const sev = issue.severity;
    push('', c.dim('─'.repeat(width)), '');
    push(
      ` ${sevColor[sev](` ${m.severity[sev].toUpperCase()} `)}  ${c.bold(issue.ruleId)}  ${c.bold(issue.title)}  ${c.dim(`(${m.locations(issue.findings.length)})`)}`,
      '',
    );
    for (const f of issue.findings) {
      // When the locations of one rule differ in severity, label the less severe ones.
      const tag = f.severity !== sev ? `  ${sevColor[f.severity](m.severity[f.severity])}` : '';
      push(`   ${c.cyan(`${f.file}:${f.line}`)}${tag}`);
      if (f.evidence) push(`     ${c.dim(f.evidence)}`);
    }
    push('', `   ${c.bold(m.whatsWrong)}`, ...wrap(issue.explain, width, '     '));
    push('', `   ${c.bold(m.howToFix)}`, ...wrap(splitSteps(issue.fix), width, '     '));
    // One prompt for every location. Plain indentation only, so it can be copied as-is.
    push('', `   ${c.bold(m.fixPrompt)}`);
    push(...wrap(issue.fixPrompt, width, '     ').map((l) => c.magenta(l)));
  }

  push('', c.dim('─'.repeat(width)), '');
  const blocking = report.summary.critical + report.summary.high > 0;
  push(c.dim(`  ${blocking ? m.footerBlocking : m.footerOk}`), '');
  return lines.join('\n');
}
