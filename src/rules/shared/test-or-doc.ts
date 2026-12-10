import type { Finding, Lang } from '../../types.js';

/**
 * Tests, fixtures and documentation. Secrets there are usually examples, so they are reported as
 * medium instead of being ignored: if one is a real key, it is just as exposed as anywhere else.
 */
const TEST = [
  /(?:^|\/)(?:test|tests|__tests__|spec|specs|e2e|fixtures|__fixtures__|__mocks__|mocks?)\//,
  /\.(?:test|spec|unit)\.[^/]+$/,
  /(?:^|\/)test_[^/]+\.py$/,
  /_test\.(?:go|py|rb)$/,
  /(?:^|\/)conftest\.py$/,
];
const DOC = /\.(?:md|mdx|markdown)$/i;

/** Tests and fixtures (not documentation). */
export const isTest = (path: string): boolean => TEST.some((re) => re.test(path));
/** Markdown documentation outside tests and fixtures. */
export const isDoc = (path: string): boolean => DOC.test(path) && !isTest(path);
export const isTestOrDoc = (path: string): boolean => isTest(path) || DOC.test(path);

/** Obvious placeholders such as "sk-proj-xxxxxxxx" or "your-key-here". */
export const PLACEHOLDER = /x{4,}|your|example|placeholder|dummy|redacted|replace|<|\.\.\.|\*{3,}/i;

const EXAMPLE_WORDS =
  /fake|test|sample|demo|dummy|example|abc(?:def|123)|1234|qwerty|passw|secret|changeme|postgres|admin|root|letmein/i;

/**
 * 8 or more letters in alphabetical order, in any case ("AbCdEfGh"): someone typed the alphabet to
 * make up a key. A random key almost never has such a run.
 */
export function hasAlphabetRun(value: string, length = 8): boolean {
  let run = 1;
  const v = value.toLowerCase();
  for (let i = 1; i < v.length; i++) {
    const step = v.charCodeAt(i) - v.charCodeAt(i - 1);
    run = step === 1 && /[a-z]/.test(v[i]!) && /[a-z]/.test(v[i - 1]!) ? run + 1 : 1;
    if (run >= length) return true;
  }
  return false;
}

/**
 * A value that reads like an example rather than a real secret: placeholder or example words,
 * a run of 5 equal characters, the alphabet in order, or fewer than 8 distinct characters (real
 * keys and generated passwords use many). Used to keep a real secret pasted into documentation at
 * full severity.
 */
export function looksLikeExample(value: string): boolean {
  return (
    PLACEHOLDER.test(value) ||
    hasAlphabetRun(value) ||
    EXAMPLE_WORDS.test(value) ||
    /(.)\1{4,}/.test(value) ||
    new Set(value).size < 8
  );
}

const NOTE: Record<Lang, string> = {
  en: 'It looks like an example, but if it is a real key, it is already exposed.',
};

const REAL_IN_DOCS_NOTE: Record<Lang, string> = {
  en:
    'this is documentation, but the value does not look like an example. A document in the ' +
    'repository is as visible as the code, so treat it as a real, exposed secret.',
};

/** Marks a finding in documentation whose value looks real, so it keeps the rule severity. */
export const REAL_IN_DOCS = { realInDocs: 'true' } as const;
const isRealInDocs = (f: Finding) => f.details?.realInDocs === 'true';

/**
 * Appends the "looks like an example" note, naming the test and doc files, to an explanation, and
 * a different note for documentation files whose value looks real.
 */
export function withExampleNote(explain: string, findings: Finding[], lang: Lang): string {
  const names = (fs: Finding[]) => [...new Set(fs.map((f) => f.file))];
  const examples = names(findings.filter((f) => isTestOrDoc(f.file) && !isRealInDocs(f)));
  const real = names(findings.filter(isRealInDocs));
  const notes = [explain];
  if (examples.length > 0) notes.push(`${examples.join(', ')}: ${NOTE[lang]}`);
  if (real.length > 0) notes.push(`${real.join(', ')}: ${REAL_IN_DOCS_NOTE[lang]}`);
  return notes.join('\n');
}
