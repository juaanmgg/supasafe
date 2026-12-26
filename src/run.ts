import { existsSync, statSync } from 'node:fs';
import { resolve } from 'node:path';
import { Command, CommanderError, Option } from 'commander';
import { TOOL_NAME, VERSION } from './meta.js';
import { plain } from './redact.js';
import { scan } from './scanner.js';
import { messages } from './i18n/index.js';
import { hasBlockingFindings } from './score.js';
import { buildReport } from './reporters/report.js';
import { renderJson } from './reporters/json.js';
import { renderPretty } from './reporters/pretty.js';
import { renderSarif } from './reporters/sarif.js';

export const FORMATS = ['pretty', 'json', 'sarif'] as const;
export type Format = (typeof FORMATS)[number];

export interface CliOptions {
  path: string;
  format: Format;
}

export interface Io {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  /** Use colors in the pretty report. Defaults to false when not given. */
  color?: boolean;
  /** Terminal width for wrapping. */
  width?: number;
}

export const EXIT_OK = 0;
export const EXIT_FINDINGS = 1;
export const EXIT_USAGE = 2;

const defaultIo: Io = {
  stdout: (t) => process.stdout.write(t),
  stderr: (t) => process.stderr.write(t),
  color: process.stdout.isTTY && !('NO_COLOR' in process.env),
  width: process.stdout.columns,
};

/** Parses CLI arguments (without the node/script prefix). Throws CommanderError on bad input. */
export function parseArgs(args: string[], io: Io = defaultIo): CliOptions {
  const program = new Command()
    .name(TOOL_NAME)
    .description('Scan your own project folder for common security mistakes in AI-built apps.')
    .version(VERSION)
    .argument('[path]', 'project folder to scan', '.')
    .addOption(
      new Option('--format <format>', 'output format: text, JSON or SARIF 2.1.0 (for CI)')
        .choices(FORMATS)
        .default('pretty'),
    )
    .option('--json', 'output results as JSON (same as --format json)', false)
    .exitOverride()
    .configureOutput({ writeOut: io.stdout, writeErr: io.stderr });

  program.parse(args, { from: 'user' });
  const opts = program.opts<{ json: boolean; format: Format }>();
  if (opts.json && opts.format !== 'pretty' && opts.format !== 'json') {
    program.error(`error: --json cannot be combined with --format ${opts.format}`);
  }
  const [path = '.'] = program.args;
  return { path, format: opts.json ? 'json' : opts.format };
}

function validatePath(path: string): string {
  const abs = resolve(path);
  if (!existsSync(abs) || !statSync(abs).isDirectory()) {
    throw new Error(`"${path}" is not a folder.`);
  }
  return abs;
}

/** Runs the CLI and returns the process exit code. */
export async function run(args: string[], io: Io = defaultIo): Promise<number> {
  let options: CliOptions;
  try {
    options = parseArgs(args, io);
    validatePath(options.path);
  } catch (err) {
    if (err instanceof CommanderError) {
      // --help and --version exit with code 0 through exitOverride.
      return err.exitCode === 0 ? EXIT_OK : EXIT_USAGE;
    }
    io.stderr(`${TOOL_NAME}: ${plain((err as Error).message)}\n`);
    return EXIT_USAGE;
  }

  try {
    const result = await scan(options.path);
    const report = buildReport(result, 'en');
    if (report.filesScanned === 0 && report.issues.length === 0) {
      // Not a 100/100: nothing was looked at.
      const reasons = report.notices.map((n) => `  - ${n.message}\n`).join('');
      io.stderr(`${TOOL_NAME}: ${messages('en').nothingScanned(plain(options.path))}\n${reasons}`);
      return EXIT_USAGE;
    }
    io.stdout(
      options.format === 'json'
        ? renderJson(report)
        : options.format === 'sarif'
          ? renderSarif(report, 'en')
          : `${renderPretty(report, { lang: 'en', color: io.color ?? false, width: io.width })}\n`,
    );
    return hasBlockingFindings(result.findings) ? EXIT_FINDINGS : EXIT_OK;
  } catch (err) {
    io.stderr(`${TOOL_NAME}: ${plain((err as Error).message)}\n`);
    return EXIT_USAGE;
  }
}
