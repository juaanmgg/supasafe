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
 * The name a value is assigned to, right before it: `const apiKey = "`, `API_KEY=`,
 * `process.env.API_KEY || '`, `${API_KEY:-`. A word with digits or over 40 characters could be
 * another secret, and so could the user in `user:token`, so those are not taken for names.
 */
const ASSIGNED_TO =
  /(?:^|[\s,;({])((?:(?:export|const|let|var|ENV|ARG)\s+){0,2}(?:(?:process|import\.meta)\.env\.)?[A-Za-z_$][A-Za-z_$-]{0,39}\s*(?:(?::-|=|\|\||\?\?)\s*['"`]?|:\s+['"`]?|:['"`]))$/;
/**
 * The same for a quoted name (`"api_key": "`), which must open an object or an entry: in
 * `prod ? "abc" : "` the quoted text is another value, not a name.
 */
const QUOTED_NAME = /(?:^|[{,])\s*((['"])[A-Za-z_][A-Za-z_-]{0,39}\2\s*[:=]\s*['"`]?)$/;
/** With no name: an opening quote, or the object an environment variable is read from. */
const OPENING = /((?:process|import\.meta)\.env\.|['"`])$/;
/** Enough for any of the above; keeps the search cheap on minified lines. */
const MAX_LEAD = 160;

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
  const match = ASSIGNED_TO.exec(before) ?? QUOTED_NAME.exec(before) ?? OPENING.exec(before);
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
