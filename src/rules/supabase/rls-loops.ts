/**
 * RLS enabled (or disabled) table by table inside a loop of a DO block, e.g.
 *
 *   do $$ declare t text; begin
 *     foreach t in array array['a', 'b'] loop
 *       execute format('alter table public.%I enable row level security', t);
 *     end loop;
 *   end $$;
 *
 * Fixed lists written in the code are understood: an array literal, an array variable declared
 * with a literal, or `select * from (values ...)`. So is a loop over every table of the public
 * schema (`select tablename from pg_tables where schemaname = 'public'`, or the same from
 * information_schema.tables), which reaches every public table that exists when it runs: its
 * event has the key `public.*`. Loops over any other query are skipped on purpose: the tables they
 * touch cannot be known from the code.
 */

export interface LoopRlsEvent {
  key: string;
  enabled: boolean;
  /** Index of the `execute` in the prepared SQL text. */
  index: number;
}

const WORD = /^[A-Za-z_][A-Za-z0-9_]*$/;

/** Blanks comments, keeping string literals and every character position. */
export function blankComments(body: string): string {
  let out = '';
  let i = 0;
  while (i < body.length) {
    if (body.startsWith('--', i)) {
      const end = body.indexOf('\n', i);
      const stop = end === -1 ? body.length : end;
      out += ' '.repeat(stop - i);
      i = stop;
    } else if (body.startsWith('/*', i)) {
      const end = body.indexOf('*/', i + 2);
      const stop = end === -1 ? body.length : end + 2;
      out += body.slice(i, stop).replace(/[^\n]/g, ' ');
      i = stop;
    } else if (body[i] === "'") {
      const stop = endOfString(body, i);
      out += body.slice(i, stop);
      i = stop;
    } else {
      out += body[i];
      i++;
    }
  }
  return out;
}

/** Index just after the string literal that starts at `i` (which is a quote). */
function endOfString(s: string, i: number): number {
  let j = i + 1;
  while (j < s.length) {
    if (s[j] === "'" && s[j + 1] === "'") j += 2;
    else if (s[j] === "'") return j + 1;
    else j++;
  }
  return s.length;
}

const unquote = (lit: string) => lit.slice(1, -1).replace(/''/g, "'");

/** ['a', 'b'] from "array['a', 'b']" (optionally with ::text casts); undefined if anything else. */
function arrayLiteral(src: string): string[] | undefined {
  const m = /^array\s*\[([^\]]*)\](?:\s*::\s*\w+(?:\s*\[\s*\])?)?$/i.exec(src.trim());
  if (!m) return undefined;
  const items = m[1]!.split(',').map((x) => /^\s*'([^']*)'(?:\s*::\s*\w+)?\s*$/.exec(x)?.[1]);
  if (items.length === 0 || items.some((x) => x === undefined || !WORD.test(x))) return undefined;
  return items as string[];
}

/** Index of the `end loop` that closes the loop whose body starts at `from`. */
function endOfLoop(b: string, from: number): number | undefined {
  const re = /\bend\s+loop\b|\bloop\b/gi;
  re.lastIndex = from;
  let depth = 1;
  for (let m = re.exec(b); m; m = re.exec(b)) {
    depth += /^end/i.test(m[0]) ? -1 : 1;
    if (depth === 0) return m.index;
  }
  return undefined;
}

/** Splits "a, 'b', rec.c" into trimmed arguments, keeping string literals whole. */
function splitArgs(src: string): string[] | undefined {
  const args: string[] = [];
  let cur = '';
  for (let i = 0; i < src.length; i++) {
    const ch = src[i]!;
    if (ch === "'") {
      const stop = endOfString(src, i);
      cur += src.slice(i, stop);
      i = stop - 1;
    } else if (ch === ',') {
      args.push(cur.trim());
      cur = '';
    } else if (ch === '(' || ch === ')') {
      return undefined; // a function call such as quote_ident(t): not understood
    } else cur += ch;
  }
  args.push(cur.trim());
  return args;
}

/** `alter table [public.|%I.]%I enable|disable row level security`, the only format understood. */
const ALTER_FORMAT =
  /^\s*alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(?:(public)\.|(%I)\.)?%I\s+(enable|disable)\s+row\s+level\s+security\s*;?\s*$/i;
const EXECUTE_FORMAT = /\bexecute\s+format\s*\(\s*('(?:[^']|'')*')\s*,([^;]*)\)\s*;/gi;

/** Placeholders of format() that take an argument (%I, %s, %L), not "%%". */
const placeholders = (fmt: string) => fmt.replace(/%%/g, '').match(/%[IsL]/g)?.length ?? 0;

/** Resolves one argument of format() to a value per iteration, or undefined if unknown. */
type Resolve = (arg: string) => string[] | undefined;

function loopEvents(
  b: string,
  start: number,
  end: number,
  base: number,
  resolve: Resolve,
  evenInsideIf = false,
) {
  const events: LoopRlsEvent[] = [];
  const body = b.slice(start, end);
  for (const m of body.matchAll(EXECUTE_FORMAT)) {
    // Only executes that run on every iteration: skip any inside an IF.
    const before = body.slice(0, m.index);
    const thens = before.match(/\bthen\b/gi)?.length ?? 0;
    const endIfs = before.match(/\bend\s+if\b/gi)?.length ?? 0;
    if (thens > endIfs && !evenInsideIf) continue;
    const fmt = unquote(m[1]!);
    const args = splitArgs(m[2]!);
    // Positional placeholders (%1$I) or a different number of arguments: not understood.
    if (!args || /%\d+\$/.test(fmt) || placeholders(fmt) !== args.length) continue;
    // The string may hold several statements ("grant ...; alter table ..."): each one takes the
    // arguments of its own placeholders, in order.
    let offset = 0;
    for (const stmt of fmt.split(';')) {
      const count = placeholders(stmt);
      const stmtArgs = args.slice(offset, offset + count);
      offset += count;
      const f = ALTER_FORMAT.exec(stmt);
      if (!f) continue;
      const schemaArg = f[2] ? stmtArgs[0] : undefined;
      const tableArg = f[2] ? stmtArgs[1] : stmtArgs[0];
      if (stmtArgs.length !== (f[2] ? 2 : 1) || !tableArg) continue;
      const tables = resolve(tableArg);
      if (!tables) continue;
      const schemas =
        schemaArg === undefined ? undefined : resolveSchema(schemaArg, tables, resolve);
      if (schemaArg !== undefined && (!schemas || schemas.length !== tables.length)) continue;
      tables.forEach((table, k) => {
        const schema = f[1] ? 'public' : (schemas?.[k] ?? 'public');
        events.push({
          key: `${schema}.${table}`,
          enabled: f[3]!.toLowerCase() === 'enable',
          index: base + start + m.index,
        });
      });
    }
  }
  return events;
}

/** The schema argument: a literal ('public') or the loop variable, one value per table. */
function resolveSchema(arg: string, tables: string[], resolve: Resolve): string[] | undefined {
  if (/^'[^']*'$/.test(arg)) {
    const s = unquote(arg);
    return WORD.test(s) ? tables.map(() => s) : undefined;
  }
  return resolve(arg);
}

/** An array variable declared with a literal and never assigned again. */
function declaredArray(b: string, name: string): string[] | undefined {
  const n = name.replace(/[^\w]/g, '');
  const decl = new RegExp(
    String.raw`\b${n}\s+(?:text|varchar|name|character\s+varying)\s*\[\s*\]\s*(?::=|=|default)\s*(array\s*\[[^\]]*\](?:\s*::\s*\w+\s*\[\s*\])?)`,
    'gi',
  );
  const found = [...b.matchAll(decl)];
  if (found.length !== 1) return undefined;
  const assigns = b.match(new RegExp(String.raw`\b${n}\s*:=`, 'gi'))?.length ?? 0;
  const intos = new RegExp(String.raw`\binto\s+${n}\b`, 'i').test(b);
  if (intos || assigns > 0) return undefined;
  return arrayLiteral(found[0]![1]!);
}

/** Rows of `values ('a', 1), ('b', 2)` starting at `i`; returns the rows and where they end. */
function valuesRows(b: string, i: number): { rows: string[][]; end: number } | undefined {
  const rows: string[][] = [];
  const skipSpace = () => {
    while (i < b.length && /\s/.test(b[i]!)) i++;
  };
  for (;;) {
    skipSpace();
    if (b[i] !== '(') return undefined;
    i++;
    const row: string[] = [];
    for (;;) {
      skipSpace();
      if (b[i] === "'") {
        const stop = endOfString(b, i);
        row.push(b.slice(i, stop));
        i = stop;
      } else {
        const tok = /^[\w.+-]+/.exec(b.slice(i))?.[0];
        if (!tok) return undefined;
        row.push(tok);
        i += tok.length;
      }
      const cast = /^\s*::\s*\w+/.exec(b.slice(i))?.[0];
      if (cast) i += cast.length;
      skipSpace();
      if (b[i] === ',') i++;
      else if (b[i] === ')') {
        i++;
        break;
      } else return undefined;
    }
    rows.push(row);
    skipSpace();
    if (b[i] === ',') i++;
    else return { rows, end: i };
  }
}

const FOREACH =
  /\bforeach\s+([A-Za-z_]\w*)\s+in\s+array\s+(array\s*\[[^\]]*\](?:\s*::\s*\w+\s*(?:\[\s*\])?)?|[A-Za-z_]\w*)\s+loop\b/gi;
const FOR_VALUES = /\bfor\s+([A-Za-z_]\w*)\s+in\s+select\s+\*\s+from\s*\(\s*values\b/gi;
const VALUES_ALIAS = /^\s*\)\s*(?:as\s+)?[A-Za-z_]\w*\s*\(([^)]*)\)\s*loop\b/i;

/** A loop over every table of the public schema, with nothing else in the query. */
const FOR_ALL_TABLES =
  /\bfor\s+([A-Za-z_]\w*)\s+in\s+select\s+(\*|tablename|table_name)\s+from\s+(pg_catalog\.pg_tables|pg_tables|information_schema\.tables)\s+where\s+(schemaname|table_schema)\s*=\s*'public'(\s+and\s+table_type\s*=\s*'base table')?\s+loop\b/gi;

function allTablesEvents(b: string, base: number): LoopRlsEvent[] {
  const events: LoopRlsEvent[] = [];
  for (const m of b.matchAll(FOR_ALL_TABLES)) {
    const [, v, col, from, where, baseTable] = m.map((x) => x?.toLowerCase());
    const pg = from!.endsWith('pg_tables');
    // The columns must belong to the catalog that is queried; table_type only exists in one.
    if (pg !== (where === 'schemaname') || (pg && baseTable)) continue;
    const name = pg ? 'tablename' : 'table_name';
    if (col !== '*' && col !== name) continue;
    const start = m.index + m[0].length;
    const end = endOfLoop(b, start);
    if (end === undefined) continue;
    const resolve: Resolve = (arg) => {
      const a = arg.toLowerCase();
      return a === `${v}.${name}` || (col === name && a === v) ? ['*'] : undefined;
    };
    events.push(...loopEvents(b, start, end, base, resolve).filter((e) => e.key === 'public.*'));
  }
  return events;
}

function eventsInBody(b: string, base: number): LoopRlsEvent[] {
  const events: LoopRlsEvent[] = allTablesEvents(b, base);
  // With the name written in the call: format('alter table %I ...', 'todos'). Inside an IF it counts
  // like a plain "alter table" there, usually next to the "create table" of the same condition.
  const written: Resolve = (arg) => (/^'\w+'$/.test(arg) ? [unquote(arg)] : undefined);
  events.push(...loopEvents(b, 0, b.length, base, written, true));
  for (const m of b.matchAll(FOREACH)) {
    const list = /^array\b/i.test(m[2]!) ? arrayLiteral(m[2]!) : declaredArray(b, m[2]!);
    const start = m.index + m[0].length;
    const end = endOfLoop(b, start);
    if (!list || end === undefined) continue;
    const v = m[1]!.toLowerCase();
    events.push(
      ...loopEvents(b, start, end, base, (arg) => (arg.toLowerCase() === v ? list : undefined)),
    );
  }
  for (const m of b.matchAll(FOR_VALUES)) {
    const parsed = valuesRows(b, m.index + m[0].length);
    if (!parsed) continue;
    const alias = VALUES_ALIAS.exec(b.slice(parsed.end));
    if (!alias) continue;
    const cols = alias[1]!.split(',').map((c) => c.trim().toLowerCase());
    if (parsed.rows.some((r) => r.length !== cols.length)) continue;
    const start = parsed.end + alias[0].length;
    const end = endOfLoop(b, start);
    if (end === undefined) continue;
    const rec = m[1]!.toLowerCase();
    const resolve: Resolve = (arg) => {
      const [r, col, extra] = arg.toLowerCase().split('.');
      const k = cols.indexOf(col ?? '');
      if (r !== rec || extra !== undefined || k === -1) return undefined;
      const vals = parsed.rows.map((row) => row[k]!);
      if (vals.some((x) => !/^'[^']*'$/.test(x) || !WORD.test(unquote(x)))) return undefined;
      return vals.map(unquote);
    };
    events.push(...loopEvents(b, start, end, base, resolve));
  }
  return events;
}

/**
 * Whether the dollar-quoted body at `start` is an anonymous DO block, which runs when the migration
 * runs; a function body only runs when called.
 */
export function isDoBlock(text: string, start: number): boolean {
  let end = start;
  while (end > 0 && /\s/.test(text[end - 1]!)) end--; // it can be long: comments are blanked
  return /\bdo(?:\s+language\s+(?:\w+|'[^']*'))?$/i.test(text.slice(Math.max(0, end - 60), end));
}

/**
 * RLS events of the loops inside the DO blocks of a prepared SQL text (whose dollar-quoted bodies
 * are kept as written).
 */
export function rlsInDoLoops(text: string, dollarRanges: [number, number][]): LoopRlsEvent[] {
  const events: LoopRlsEvent[] = [];
  for (const [s, e] of dollarRanges) {
    if (!isDoBlock(text, s)) continue;
    events.push(...eventsInBody(blankComments(text.slice(s, e)), s));
  }
  return events;
}
