/**
 * Minimal SQL pre-processing for migration analysis: blanks out comments and the
 * contents of string literals (keeping every newline so line numbers stay valid)
 * and records where dollar-quoted bodies ($$ ... $$) and quoted names ("...") are.
 */
export interface PreparedSql {
  text: string;
  /** [start, end) ranges of dollar-quoted bodies in `text`. */
  dollarRanges: [number, number][];
  /** [start, end) ranges of double-quoted names in `text`, such as a policy name. */
  quotedRanges: [number, number][];
}

const blank = (s: string) => s.replace(/[^\n]/g, ' ');

/** Index after the block comment that starts at `i`, with the comments nested in it (Postgres). */
function endOfNestedComment(sql: string, i: number): number | undefined {
  const mark = /\/\*|\*\//g;
  mark.lastIndex = i;
  let depth = 0;
  for (let m = mark.exec(sql); m; m = mark.exec(sql)) {
    depth += m[0] === '/*' ? 1 : -1;
    if (depth === 0) return mark.lastIndex;
  }
  return undefined;
}

export function prepareSql(sql: string): PreparedSql {
  let out = '';
  const dollarRanges: [number, number][] = [];
  const quotedRanges: [number, number][] = [];
  let nested = true;
  let i = 0;
  while (i < sql.length) {
    const rest = sql.slice(i);
    if (rest.startsWith('--')) {
      const end = sql.indexOf('\n', i);
      const stop = end === -1 ? sql.length : end;
      out += blank(sql.slice(i, stop));
      i = stop;
    } else if (rest.startsWith('/*')) {
      let stop = nested ? endOfNestedComment(sql, i) : undefined;
      if (stop === undefined) {
        // A path such as "functions/*.ts" in a comment opens one that never closes: from here on,
        // a comment ends at the first mark.
        nested = false;
        const end = sql.indexOf('*/', i + 2);
        stop = end === -1 ? sql.length : end + 2;
      }
      out += blank(sql.slice(i, stop));
      i = stop;
    } else if (sql[i] === "'") {
      // E'Don\'t': only in an escape string does a backslash escape the quote.
      const escapes = /(?<![\w$])e$/i.test(sql.slice(Math.max(0, i - 2), i));
      let j = i + 1;
      while (j < sql.length) {
        if (escapes && sql[j] === '\\') j += 2;
        else if (sql[j] === "'" && sql[j + 1] === "'") j += 2;
        else if (sql[j] === "'") break;
        else j++;
      }
      out += `'${blank(sql.slice(i + 1, j))}'`;
      i = Math.min(j + 1, sql.length);
    } else if (sql[i] === '"') {
      const end = sql.indexOf('"', i + 1);
      const stop = end === -1 ? sql.length : end + 1;
      quotedRanges.push([out.length, out.length + (stop - i)]);
      out += sql.slice(i, stop);
      i = stop;
    } else {
      const tag = /^\$[A-Za-z_]*\$/.exec(rest)?.[0];
      if (tag) {
        const end = sql.indexOf(tag, i + tag.length);
        const stop = end === -1 ? sql.length : end + tag.length;
        dollarRanges.push([out.length, out.length + (stop - i)]);
        out += sql.slice(i, stop);
        i = stop;
      } else {
        out += sql[i];
        i++;
      }
    }
  }
  return { text: out, dollarRanges, quotedRanges };
}

/** Line of each index of a text. Fast when the indexes come in order, as in a list of matches. */
export function lineCounter(text: string): (index: number) => number {
  let line = 1;
  let from = 0;
  return (index) => {
    if (index < from) [line, from] = [1, 0];
    for (let i = text.indexOf('\n', from); i !== -1 && i < index; i = text.indexOf('\n', from)) {
      line++;
      from = i + 1;
    }
    return line;
  };
}

export function inRanges(index: number, ranges: [number, number][]): boolean {
  return ranges.some(([s, e]) => index >= s && index < e);
}

/** SQL identifier, quoted ("My Table") or not (my_table). */
export const IDENT = String.raw`(?:"[^"]+"|[A-Za-z_][A-Za-z0-9_$]*)`;
/** Optionally schema-qualified identifier. */
export const QUALIFIED = String.raw`${IDENT}(?:\s*\.\s*${IDENT})?`;

/** Splits and normalizes "Schema"."Table" / schema.table into { schema, table }. */
export function parseQualified(raw: string): { schema: string; table: string } {
  const parts = raw.match(new RegExp(IDENT, 'g')) ?? [];
  const norm = (p: string) => (p.startsWith('"') ? p.slice(1, -1) : p.toLowerCase());
  if (parts.length >= 2) return { schema: norm(parts[0]!), table: norm(parts[1]!) };
  return { schema: 'public', table: norm(parts[0] ?? '') };
}
