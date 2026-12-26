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
 * Characters that are not seen or change how the rest is seen: line breaks, terminal codes, text
 * direction, zero width... The names of files, tables and variables belong to whoever wrote the
 * project, and could use them to forge or hide lines of the report.
 */
const INVISIBLE = /[\p{C}\p{DI}\p{Zl}\p{Zp}\u2800]/gu;

/** The text in one line, with no long gaps and a visible mark in place of each of those characters. */
export const plain = (text: string): string =>
  text.replace(/\t|\p{Zs}{3,}/gu, ' ').replace(INVISIBLE, '\uFFFD');

/** What the texts say instead of a name that does not look like one. */
export const UNUSUAL = '<unusual name, read it in the code>';

const HIDDEN = '…';

/** One word of a name. Quotes are only for tables: public."Users". */
const WORD = /^"?[\p{L}\p{N}\p{M}_$-]+"?$/u;
/** Scripts that write whole sentences without spaces. */
const NO_SPACES =
  /[\p{scx=Han}\p{scx=Hira}\p{scx=Kana}\p{scx=Thai}\p{scx=Lao}\p{scx=Khmer}\p{scx=Mymr}]/gu;
const isLong = (text: string) => text.length > 120 || (text.match(NO_SPACES)?.length ?? 0) > 8;

/** users, public.todos, public."Users", OPENAI_API_KEY, spring.jwt.secret, db.abc.supabase.co... */
function isName(text: string, maxParts = 6): boolean {
  if (text === '' || text === HIDDEN || OWN_NAMES.has(text)) return true;
  const parts = text.split('.');
  return !isLong(text) && parts.length <= maxParts && parts.every((p) => WORD.test(p));
}

/** Words of a path: "ai.ts", "[id].tsx", "(app)", "@acme", "Juan's"... */
const PATH_WORD = /^(?!.*(?:\]\(|\$\())[\p{L}\p{N}\p{M}_.@+$()[\]=#'-]+$/u;
/** What copying a file adds to its name: "index copy 2.html", "a - Copy (1).ts", "photo (1).ts". */
const COPY_SUFFIX = /(?: - copy)?(?: \d+| \(\d+\))?(\.\w{1,8})?$/i;
/** "01 - Intro" */
const ORDER_PREFIX = /^\d+ - /;
/** More spaces than these, and the names read like a sentence. */
const MAX_SPACES = { part: 1, path: 2 };

/** The path, with the parts that do not look like the name of a file or a folder replaced. */
export function safePath(path: string): string {
  let total = 0;
  const parts = path.split('/');
  return parts
    .map((part, i) => {
      const words = part.replace(COPY_SUFFIX, '$1').replace(ORDER_PREFIX, '').split(' ');
      const spaces = words.length - 1;
      total += spaces;
      if (
        !isLong(part) &&
        (spaces === 0 || (spaces <= MAX_SPACES.part && total <= MAX_SPACES.path)) &&
        words.every((w) => PATH_WORD.test(w)) &&
        !/(?:^|\s)\d+\.(?:\s|$)/.test(part) // "2. x" would look like a step
      ) {
        return part;
      }
      // The kind of file still matters for the advice.
      const kind =
        i === parts.length - 1 ? /(?:\.(?:test|spec))?\.[a-z0-9]{1,8}$/i.exec(part) : null;
      return UNUSUAL + (kind?.[0] ?? '');
    })
    .join('/');
}

/** In quotes and never a link: for a message that a person reads, which does need the name. */
const quoted = (text: string) =>
  JSON.stringify(text.length > 120 ? `${text.slice(0, 120)}…` : text).replaceAll('](', '] (');

/** A path for a message: in quotes when it is not an ordinary one. */
export const quotedPath = (path: string): string => {
  const name = path.replace(/\/$/, '');
  return safePath(name) === name ? path : quoted(path);
};

/** Details written by the rules themselves, never taken from the scanned project. */
const OWN_DETAILS = new Set(['provider', 'dashboard', 'type', 'scheme']);
/** Our own labels for secrets with no name in the code. */
const OWN_NAMES = new Set(['app secret', 'session secret']);
/** The start and the end of a masked secret: at most 12 of its characters. */
const MASKED = /^[!-_a-~]{0,8}\*{4}(?:…[!-_a-~]{4})?$/;

/**
 * The finding as the explanations and the fix prompt can use it. The prompt is pasted into an AI
 * tool, so a name that could be read as an instruction is not copied: it says where to find it.
 */
export function forTexts<T extends Finding>(f: T): T {
  const detail = (key: string, value: string) =>
    OWN_DETAILS.has(key) ||
    (key === 'masked' ? MASKED.test(value) : isName(value, key === 'host' ? 7 : undefined))
      ? value
      : key === 'masked'
        ? '****'
        : UNUSUAL;
  return {
    ...f,
    file: safePath(f.file),
    ...(f.details && {
      details: Object.fromEntries(Object.entries(f.details).map(([k, v]) => [k, detail(k, v)])),
    }),
  };
}

/** The lists of names ("a, b") of a coverage note, as its message can use them. */
export function noteForTexts(note: CoverageNote): CoverageNote {
  if (!note.details) return note;
  const names = (key: string, list: string) =>
    [
      ...new Set(
        list.split(', ').map((n) => (key === 'files' ? quotedPath(n) : isName(n) ? n : quoted(n))),
      ),
    ].join(', ');
  return {
    ...note,
    details: Object.fromEntries(Object.entries(note.details).map(([k, v]) => [k, names(k, v)])),
  };
}

/**
 * The single point every finding goes through before any reporter sees it. Each rule masks what it
 * reports, but it knows nothing about the secrets of other rules: here, every secret that any rule
 * recognizes in the line of the finding is masked in all of its texts, which also become `plain`.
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
    plain(mask(mask(text, secretsInLine(line)), indexOf(secretsIn(text))));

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
