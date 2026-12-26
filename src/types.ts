export type Severity = 'critical' | 'high' | 'medium' | 'low';
export const SEVERITIES: readonly Severity[] = ['critical', 'high', 'medium', 'low'];

export type Category = 'secrets' | 'frontend' | 'supabase' | 'firebase' | 'build' | 'code';

/** The CLI is English only. Kept as a type so another language could be added later. */
export const LANGS = ['en'] as const;
export type Lang = (typeof LANGS)[number];

export interface SourceFile {
  /** Path relative to the scanned root, always with "/" separators. */
  path: string;
  content: string;
  lines: string[];
  /**
   * Whether git tracks this file: true when it is versioned, false when the folder is a git
   * repository and the file is not in it, undefined when that is unknown (no git, not a repo).
   */
  tracked?: boolean;
}

export interface RuleContext {
  /** Absolute path of the scanned folder. */
  root: string;
  /** Files accepted by the rule's `appliesTo`. */
  files: SourceFile[];
  /** Every scanned file, for rules that need a project-wide view. */
  allFiles: SourceFile[];
  /**
   * .env files that .gitignore excludes. They are not part of the repository, so rules ignore
   * them, except for values that the build copies into the website anyway (VITE_, NEXT_PUBLIC_...).
   */
  ignoredEnvFiles?: SourceFile[];
}

export interface Finding {
  ruleId: string;
  file: string;
  /** 1-based line number. */
  line: number;
  column?: number;
  /** Short excerpt shown to the user. MUST already be masked if it contains a secret. */
  evidence?: string;
  /** Extra values for the texts, e.g. { provider: 'OpenAI' } or { table: 'todos' }. */
  details?: Record<string, string>;
  /**
   * Severity of this particular finding, when it differs from the rule's. Never more severe than
   * `Rule.severity`, which is the maximum the rule can report.
   */
  severity?: Severity;
}

/** `CoverageNote.key` for secrets in files that are not in the repository yet. */
export const NOT_IN_GIT = 'not-in-git';

/** Something that the scan did not look at, whatever the rules. */
export interface ScanNotice {
  key: 'unreadable' | 'too-large' | 'binary' | 'link' | 'git-failed';
  /** Files and folders it is about. */
  files: string[];
}

/** Something a rule could not verify (e.g. no SQL migrations to check RLS). */
export interface CoverageNote {
  ruleId: string;
  /** Key into the rule's `coverageText`. */
  key: string;
  /** Values for the message, e.g. { tables: 'public.a, public.b' }. */
  details?: Record<string, string>;
}

export interface RuleResult {
  findings: Finding[];
  coverage?: CoverageNote[];
}

export interface RuleText {
  title: string;
  /** What is wrong and why it matters, in plain language. Can depend on the findings. */
  explain: string | ((findings: Finding[]) => string);
  /** How to fix it, for every finding of the rule (it can depend on where they are). */
  fix: (findings: Finding[]) => string;
  /**
   * One ready-to-paste prompt for Claude/Lovable covering every location of the rule.
   * Must never contain an unmasked secret.
   */
  fixPrompt: (findings: Finding[]) => string;
}

export interface Rule {
  id: string;
  /** Maximum severity of the rule; single findings may be less severe (`Finding.severity`). */
  severity: Severity;
  category: Category;
  appliesTo: (file: SourceFile) => boolean;
  check: (ctx: RuleContext) => RuleResult;
  /**
   * Every secret this rule recognizes in a text, whether or not it would report it. Used to mask
   * them in the findings of all the rules (`src/redact.ts`), so it should rather find too many.
   */
  secretsIn?: (text: string) => string[];
  text: Record<Lang, RuleText>;
  coverageText?: Record<Lang, Record<string, string | ((note: CoverageNote) => string)>>;
  /**
   * For some coverage keys, a ready-to-run check (e.g. a read-only SQL query for the Supabase SQL
   * editor) so the user can verify by hand what the rule could not. Shown as-is, so it can be copied.
   */
  coverageCheck?: Record<Lang, Record<string, string | ((note: CoverageNote) => string)>>;
}
