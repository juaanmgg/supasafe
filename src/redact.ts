import { maskSecret } from './mask.js';
import type { CoverageNote, Finding, Rule } from './types.js';

const MIN_LENGTH = 8;

/**
 * Values that are safe to replace wherever they appear. Shorter ones, and single lowercase words
 * ("postgres", "production"), also appear in texts that have nothing to do with the secret.
 */
const isDistinctive = (value: string) =>
  value.length >= MIN_LENGTH &&
  !value.includes('****') && // already masked
  !(value.length < 16 && /^[a-z]+$/.test(value));

/**
 * Secrets by their first characters, longest first, so that masking a text takes the same time
 * however many there are: a minified line can have thousands of them, and as many findings.
 */
type Index = Map<string, string[]>;

function indexOf(secrets: string[]): Index {
  const index: Index = new Map();
  for (const s of [...new Set(secrets)].sort((x, y) => y.length - x.length)) {
    const start = s.slice(0, MIN_LENGTH);
    const same = index.get(start);
    if (same) same.push(s);
    else index.set(start, [s]);
  }
  return index;
}

function mask(text: string, index: Index): string {
  if (index.size === 0) return text;
  let out = '';
  for (let i = 0; i < text.length;) {
    const secret = index.get(text.slice(i, i + MIN_LENGTH))?.find((s) => text.startsWith(s, i));
    out += secret ? maskSecret(secret) : text[i];
    i += secret ? secret.length : 1;
  }
  return out;
}

/**
 * The single point every finding goes through before any reporter sees it. Each rule masks what it
 * reports, but it knows nothing about the secrets of other rules: here, every secret that any rule
 * recognizes in the line of the finding is masked in all of its texts.
 */
export function createRedactor(rules: Rule[]) {
  const secretsIn = (text: string): string[] =>
    rules.flatMap((r) => r.secretsIn?.(text) ?? []).filter(isDistinctive);

  const lines = new Map<string, Index>();
  const secretsInLine = (line: string): Index => {
    let index = lines.get(line);
    if (!index) lines.set(line, (index = indexOf(secretsIn(line))));
    return index;
  };

  /** Masks the secrets of the line, and any other that the text itself contains. */
  const clean = (text: string, line: string) =>
    mask(mask(text, secretsInLine(line)), indexOf(secretsIn(text)));

  const cleanAll = (details: Record<string, string>, line: string) =>
    Object.fromEntries(Object.entries(details).map(([k, v]) => [k, clean(v, line)]));

  return {
    finding<T extends Finding>(f: T, line = ''): T {
      return {
        ...f,
        // Only what is a secret by itself: a password can be the same as a folder of the path.
        file: clean(f.file, ''),
        ...(f.evidence !== undefined && { evidence: clean(f.evidence, line) }),
        ...(f.details && { details: cleanAll(f.details, line) }),
      };
    },
    /** A path, which can only have a secret by itself. */
    path: (path: string) => clean(path, ''),
    coverage(note: CoverageNote): CoverageNote {
      return { ...note, ...(note.details && { details: cleanAll(note.details, '') }) };
    },
  };
}
