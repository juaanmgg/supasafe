const SUFFIX_LEN = 4;
const MAX_PREFIX_LEN = 8;

/**
 * Masks a secret so it can be shown safely: "sk-ant-api03-abcd...a1b2" -> "sk-ant-****…a1b2".
 * Keeps a recognizable prefix (up to the last "-" or "_" in the first chars) and the last 4 chars,
 * and never reveals more than 40% of the secret.
 */
export function maskSecret(secret: string): string {
  const maxVisible = Math.floor(secret.length * 0.4);
  if (maxVisible < SUFFIX_LEN + 1) {
    return '****';
  }
  const head = secret.slice(0, MAX_PREFIX_LEN);
  const sep = Math.max(head.lastIndexOf('-'), head.lastIndexOf('_'));
  let prefixLen = sep >= 0 ? sep + 1 : SUFFIX_LEN;
  prefixLen = Math.min(prefixLen, maxVisible - SUFFIX_LEN);
  return `${secret.slice(0, prefixLen)}****…${secret.slice(-SUFFIX_LEN)}`;
}

const MAX_EVIDENCE_LEN = 120;
const HIDDEN = '…';

/**
 * Whether a word has the shape of a name (JWT_SECRET, x-api-key, accessTokenSecret) and not of a
 * random value: few digits, not too long, and no mix of upper and lower case other than camelCase.
 */
export function looksLikeName(word: string): boolean {
  return word.split('.').every((part) => {
    const segments = part.split(/[_-]/).filter((s) => !/^\d{1,4}$/.test(s)); // JWT_SECRET_2024
    if (part.length > 40 || (segments.join('').match(/\d/g)?.length ?? 0) > 2) return false;
    return segments.every((s) => {
      const letters = s.replace(/[\d$]/g, '');
      if (/^(?:[A-Z]*|[A-Z]?[a-z]*)$/.test(letters)) return true;
      // camelCase with other separators is more likely a value glued to a name (myValueJWT_SECRET).
      // So is a digit in the middle (my42ValueApiKey), but not at the end (apiKey2).
      if (/\d./.test(s.replace(/\d+$/, ''))) return false;
      return segments.length === 1 && letters.length / wordsOf(letters).length >= 3;
    });
  });
}

/** "xApiKey" and "X_API_KEY" -> ["x", "api", "key"] */
const wordsOf = (name: string): string[] =>
  (name.match(/[A-Z]+(?![a-z])|[A-Z]?[a-z]+/g) ?? []).map((w) => w.toLowerCase());

const CREDENTIAL_WORDS = new Set(
  (
    'key apikey token secret secrets password passwd pass pwd auth authorization bearer credential ' +
    'credentials url uri dsn api database db jwt'
  ).split(' '),
);
/** A name such as OPENAI_API_KEY. Any other word before a secret could be a password itself. */
const isCredentialName = (name: string) =>
  looksLikeName(name) && wordsOf(name).some((w) => CREDENTIAL_WORDS.has(w));

/**
 * What a value is assigned to, right before it: `const apiKey = "`, `API_KEY=`, `"api_key": "`,
 * `process.env.API_KEY || '`, `${API_KEY:-`. The name is group 2.
 */
const ASSIGNED_TO =
  /(?<![\w$.-])((?:(?:export|const|let|var|ENV|ARG)\s+){0,2}(?:(?:process|import\.meta)\.env\.)?['"]?([A-Za-z_$][\w$-]*)['"]?\s*(?::-|=|\|\||\?\?|:)\s*['"`]?)$/;
/** With no name: an opening quote, or the object an environment variable is read from. */
const OPENING = /((?:process|import\.meta)\.env\.|['"`])$/;
/** Enough for any of the above; keeps the search cheap on minified lines. */
const MAX_LEAD = 160;

/**
 * Whether what starts at `index` is where a name goes: the start of a line, a statement or an entry.
 * After a "=", ":" or "?" it is a value, or a value with a name glued to it: two lines of a .env
 * joined by a missing line break (ADMIN_PASSWORD=<password>JWT_SECRET="...").
 */
export function isNamePosition(line: string, index: number): boolean {
  const before = line.slice(Math.max(0, index - MAX_LEAD), index);
  if (/(?:process|import\.meta)\.env\.$|\benv\w*\(\s*['"]$/i.test(before)) return true;
  // An unquoted value can contain any separator: ADMIN_PASSWORD=<part>,<part>JWT_SECRET="..."
  if (/(?:^|\s)[\w.$-]+[=:](?!\$\{)[^\s"'`]+$/.test(before)) return false;
  return !/[=:?|&]/.test(before.split(/[,;({[]/).at(-1)!);
}

/** Quotes, brackets and separators, which reveal nothing. */
const PUNCTUATION = /^[\s'"`,;()[\]{}]*/;

/**
 * Excerpt of a line that is safe to show: `shown` in place of the text between `start` and `end`,
 * with the name it is assigned to. Everything else on the line becomes "…", because it may contain
 * other secrets, including some that no rule recognizes. `shown` must already be masked.
 */
export function excerpt(line: string, start: number, end: number, shown: string): string {
  const cut = Math.max(0, start - MAX_LEAD);
  // A line cut in the middle of a word must not look like the start of a name.
  const before = (cut > 0 ? '\0' : '') + line.slice(cut, start);
  const assigned = ASSIGNED_TO.exec(before);
  const match =
    assigned && isCredentialName(assigned[2]!) && isNamePosition(before, assigned.index)
      ? assigned
      : OPENING.exec(before);
  const lead = match?.[1] ?? '';
  const rest = before.slice(0, before.length - lead.length);
  const after = line.slice(end);
  const tail = PUNCTUATION.exec(after)![0];

  const out = [
    PUNCTUATION.exec(rest)![0] === rest ? rest : `${HIDDEN} `,
    lead,
    shown,
    tail,
    tail === after ? '' : HIDDEN,
  ]
    .join('')
    .trim();
  return out.length > MAX_EVIDENCE_LEN ? `${out.slice(0, MAX_EVIDENCE_LEN - 1)}…` : out;
}
