import type { Finding, Rule, SourceFile } from '../../types.js';
import { usesSupabaseInBrowser } from '../shared/client-files.js';
import { at, bullets } from '../shared/prompt.js';
import { rlsCheckSql } from './rls-check-sql.js';
import { hasRlsEventTrigger } from './rls-event-trigger.js';
import { blankComments, isDoBlock, rlsInDoLoops } from './rls-loops.js';
import { IDENT, QUALIFIED, inRanges, lineCounter, parseQualified, prepareSql } from './sql.js';

const ID = 'SUPA-002';

/** Supabase migrations and declarative schema: supabase/migrations/, supabase/schema.sql, supabase/schemas/. */
const SUPABASE_SQL = /(?:^|\/)supabase\/(?:migrations\/|schemas?\/|schema\.sql$)/;
/** SQL that never runs as a migration: rollback scripts and database tests. */
const NOT_A_MIGRATION = /(?:^|\/)(?:rollbacks?|tests?|__tests__)\//;

/** Backups of old migrations (migrations_backup/, backup/...) never run again. */
const BACKUP_DIR = /(?:^|\/)[^/]*backup[^/]*\//i;
/** Loose SQL files right in supabase/ (RUN_ME.sql, setup.sql...), often pasted in the SQL editor. */
const LOOSE_SQL = /(?:^|\/)supabase\/[^/]+\.sql$/;
/** Schema dumps in the root folder: a snapshot of the real database. */
const SCHEMA_DUMP = /^(?:supabase_export[^/]*|schema(?:[_-]only)?)\.sql$/i;
const ROOT_SQL = /^[^/]+\.sql$/i;
/** What pg_dump writes at the top; "supabase db dump" keeps only the second one. */
const PG_DUMP = /^-- PostgreSQL database dump|\bpg_catalog\.set_config\('search_path'/m;
/** Drizzle Kit migrations (drizzle/, drizzle/migrations/...). Some projects use them on Supabase. */
const DRIZZLE_SQL = /(?:^|\/)drizzle\/(?:[^/]+\/)*[^/]+\.sql$/;
/** What only a Supabase database has: its auth schema, or RLS (which only matters there). */
const SUPABASE_ONLY =
  /(?<![\w$])"?auth"?\s*\.\s*(?:uid\s*\(|jwt\s*\(|"?users\b)|\brow\s+level\s+security\b/i;

/** Other tools' migrations (prisma/migrations, db/migrations...) belong to other databases. */
export const isMigration = (path: string) =>
  path.endsWith('.sql') &&
  SUPABASE_SQL.test(path) &&
  !NOT_A_MIGRATION.test(path) &&
  !BACKUP_DIR.test(path);

type Source = 'migration' | 'loose' | 'dump' | 'drizzle';

function sourceOf({ path, content }: SourceFile): Source | undefined {
  if (!path.endsWith('.sql') || BACKUP_DIR.test(path) || NOT_A_MIGRATION.test(path))
    return undefined;
  if (isMigration(path)) return 'migration';
  if (LOOSE_SQL.test(path)) return 'loose';
  if (DRIZZLE_SQL.test(path)) return 'drizzle';
  if (SCHEMA_DUMP.test(path) || (ROOT_SQL.test(path) && PG_DUMP.test(content))) return 'dump';
  return undefined;
}

type Event =
  | {
      kind: 'create';
      key: string;
      name: string;
      /** "create table if not exists": a table that already exists keeps its state. */
      ifNotExists: boolean;
      file: string;
      line: number;
      index: number;
    }
  | { kind: 'rls'; key: string; enabled: boolean; index: number }
  /** RLS changed on every table of a schema that exists at that point (a loop over pg_tables). */
  | { kind: 'rls-all'; schema: string; enabled: boolean; index: number }
  | { kind: 'drop'; key: string; index: number }
  | { kind: 'rename'; key: string; to: string; index: number };

const CREATE = new RegExp(
  String.raw`\bcreate\s+(?:(?:global\s+|local\s+)?(temp|temporary)\s+|unlogged\s+)?table\s+(if\s+not\s+exists\s+)?(${QUALIFIED})`,
  'gi',
);
const ALTER_RLS = new RegExp(
  String.raw`\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(${QUALIFIED})\s[^;]*?\b(enable|disable)\s+row\s+level\s+security`,
  'gi',
);
const RENAME = new RegExp(
  String.raw`\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(${QUALIFIED})\s+rename\s+to\s+(${IDENT})`,
  'gi',
);
/** Not "alter publication supabase_realtime drop table x", which only turns realtime off for x. */
const DROP = new RegExp(
  String.raw`(?<!\balter\s+publication\s+${IDENT}\s+)\bdrop\s+table\s+(?:if\s+exists\s+)?([^;]+)`,
  'gi',
);

function keyOf(raw: string): { key: string; schema: string; table: string } {
  const { schema, table } = parseQualified(raw);
  return { key: `${schema}.${table}`, schema, table };
}

function eventsOf(file: SourceFile): Event[] {
  const { text: raw, dollarRanges, quotedRanges } = prepareSql(file.content);
  // The bodies between $$ are kept as written: without their comments, which run nothing.
  let text = '';
  for (const [start, end] of dollarRanges)
    text += raw.slice(text.length, start) + blankComments(raw.slice(start, end));
  text += raw.slice(text.length);
  const events: Event[] = [];
  const lineOf = lineCounter(text);
  // A function body runs when it is called, if ever: its "drop table" does not count.
  const functions = dollarRanges.filter(([start]) => !isDoBlock(text, start));
  // "create table" written inside a quoted name, e.g. create policy "Users can create table rows".
  const quoted = (m: RegExpMatchArray) => inRanges(m.index!, quotedRanges);

  for (const m of text.matchAll(CREATE)) {
    // Ignore temp tables and "create table" inside function bodies.
    if (m[1] || inRanges(m.index, dollarRanges) || quoted(m)) continue;
    const { key } = keyOf(m[3]!);
    events.push({
      kind: 'create',
      key,
      name: key,
      ifNotExists: m[2] !== undefined,
      file: file.path,
      line: lineOf(m.index),
      index: m.index,
    });
  }
  // A DO block runs with the migration. Its "create table" is usually conditional (inside an IF, or
  // ignoring the error of a duplicate), so it counts as "if not exists".
  for (const [start, end] of dollarRanges) {
    if (!isDoBlock(text, start)) continue;
    const from = text.indexOf('$', start + 1) + 1;
    const created = (sql: string, indexOf: (i: number) => number) => {
      const body = prepareSql(sql);
      for (const m of body.text.matchAll(CREATE)) {
        if (m[1] || inRanges(m.index, [...body.dollarRanges, ...body.quotedRanges])) continue;
        const { key } = keyOf(m[3]!);
        const index = from + indexOf(m.index);
        const line = lineOf(index);
        events.push({
          kind: 'create',
          key,
          name: key,
          ifNotExists: true,
          file: file.path,
          line,
          index,
        });
      }
    };
    const body = text.slice(from, end);
    created(body, (i) => i);
    // execute 'create table ...', whole: 'create table t_' || x has a name that is not known.
    for (const m of body.matchAll(/\bexecute\s+'((?:[^']|'')*)'(?=\s*(?:;|into\b|using\b))/gi))
      created(m[1]!.replace(/''/g, "'"), () => m.index);
  }
  for (const m of text.matchAll(ALTER_RLS)) {
    if (quoted(m)) continue;
    events.push({
      kind: 'rls',
      key: keyOf(m[1]!).key,
      enabled: m[2]!.toLowerCase() === 'enable',
      index: m.index,
    });
  }
  // execute format('alter table public.%I enable row level security', t) in a DO loop.
  for (const e of rlsInDoLoops(text, dollarRanges)) {
    if (e.key.endsWith('.*'))
      events.push({
        kind: 'rls-all',
        schema: e.key.slice(0, -2),
        enabled: e.enabled,
        index: e.index,
      });
    else events.push({ kind: 'rls', ...e });
  }
  for (const m of text.matchAll(RENAME)) {
    if (quoted(m)) continue;
    const from = keyOf(m[1]!);
    events.push({
      kind: 'rename',
      key: from.key,
      to: `${from.schema}.${parseQualified(m[2]!).table}`,
      index: m.index,
    });
  }
  for (const m of text.matchAll(DROP)) {
    if (quoted(m) || inRanges(m.index, functions)) continue;
    const list = m[1]!.replace(/\b(?:cascade|restrict)\b/gi, '');
    for (const name of list.match(new RegExp(QUALIFIED, 'g')) ?? []) {
      events.push({ kind: 'drop', key: keyOf(name).key, index: m.index });
    }
  }
  return events.sort((a, b) => a.index - b.index);
}

interface TableState {
  name: string;
  /** Created by a loose SQL file, which may never have been run. */
  loose: boolean;
  file: string;
  line: number;
  rls: boolean;
  /** RLS was turned off on purpose, with "disable row level security". */
  disabled: boolean;
}

interface Replay {
  /** Tables that exist after running every migration, by schema-qualified name. */
  tables: Map<string, TableState>;
  /** Every table name a migration ever created or renamed to, dropped ones included. */
  everCreated: Set<string>;
}

function replay(migrations: SourceFile[], loose: SourceFile[], other: SourceFile[] = []): Replay {
  const tables = new Map<string, TableState>();
  const everCreated = new Set<string>();
  // Migrations run in file-name order (they are prefixed with a timestamp). Another tool's
  // migrations on the same database (Drizzle) are a second history, in its own order. Loose files
  // are run by hand, if at all, so they go last.
  const byPath = (a: SourceFile, b: SourceFile) => a.path.localeCompare(b.path);
  const ordered = [
    ...[...migrations].sort(byPath),
    ...[...other].sort(byPath),
    ...[...loose].sort(byPath),
  ];
  const looseFiles = new Set(loose.map((f) => f.path));
  const otherFiles = new Set(other.map((f) => f.path));
  // RLS changed on a table no migration has created yet: it was created outside the migrations
  // (e.g. in the dashboard). A later "create table if not exists" of it changes nothing.
  const rlsBeforeCreate = new Map<string, boolean>();
  // Tables some migration drops. Loose files are replayed after the migrations, but a migration
  // that drops a table (e.g. an orphan left by a loose file) shows the loose create is outdated.
  const droppedByMigration = new Set<string>();

  for (const file of ordered) {
    const isLoose = looseFiles.has(file.path);
    // How the two histories interleave is unknown: RLS enabled in one of them before the other
    // creates the table may well have run after it. Give the table the benefit of the doubt.
    const isOther = otherFiles.has(file.path);
    for (const e of eventsOf(file)) {
      const t = 'key' in e ? tables.get(e.key) : undefined;
      if (e.kind === 'create') {
        // "create table if not exists" on an existing table changes nothing.
        if (!t && !(isLoose && droppedByMigration.has(e.key))) {
          tables.set(e.key, {
            name: e.name,
            loose: isLoose,
            file: e.file,
            line: e.line,
            // A plain "create table" makes a new table, which starts without RLS.
            rls: (e.ifNotExists || isOther) && rlsBeforeCreate.get(e.key) === true,
            disabled: (e.ifNotExists || isOther) && rlsBeforeCreate.get(e.key) === false,
          });
          rlsBeforeCreate.delete(e.key);
        }
        everCreated.add(e.key);
      } else if (e.kind === 'rls') {
        if (t) {
          t.rls = e.enabled;
          t.disabled = !e.enabled;
        } else rlsBeforeCreate.set(e.key, e.enabled);
      } else if (e.kind === 'rls-all') {
        // Only the tables that exist when the loop runs: a later "create table" starts without RLS.
        for (const [key, table] of tables) {
          if (!key.startsWith(`${e.schema}.`)) continue;
          table.rls = e.enabled;
          table.disabled = !e.enabled;
        }
      } else if (e.kind === 'drop') {
        tables.delete(e.key);
        rlsBeforeCreate.delete(e.key);
        if (!isLoose) droppedByMigration.add(e.key);
      } else if (e.kind === 'rename') {
        everCreated.add(e.to);
        const pending = rlsBeforeCreate.get(e.key);
        if (pending !== undefined && !t) {
          rlsBeforeCreate.delete(e.key);
          rlsBeforeCreate.set(e.to, pending);
        }
        if (t) {
          tables.delete(e.key);
          tables.set(e.to, { ...t, name: e.to });
        }
      }
    }
  }
  return { tables, everCreated };
}

/** Tables that a schema dump of the real database shows with RLS enabled. */
function rlsInDumps(dumps: SourceFile[]): Set<string> {
  const enabled = new Set<string>();
  for (const f of dumps) {
    for (const e of eventsOf(f)) if (e.kind === 'rls' && e.enabled) enabled.add(e.key);
  }
  return enabled;
}

function findingsOf({ tables }: Replay, verified: Set<string>, autoRls: boolean): Finding[] {
  return [...tables.values()]
    .filter((t) => !t.rls && t.name.startsWith('public.') && !verified.has(t.name))
    .map((t): Finding => {
      const base = {
        ruleId: ID,
        file: t.file,
        line: t.line,
        evidence: `create table ${t.name}`,
      };
      // The trigger only acts when a table is created: it does not undo a later "disable".
      if (autoRls && !t.disabled) {
        return { ...base, severity: 'low', details: { table: t.name, autoRls: 'true' } };
      }
      if (t.loose) {
        return { ...base, severity: 'medium', details: { table: t.name, loose: 'true' } };
      }
      return { ...base, details: { table: t.name } };
    });
}

/** Types that Lovable (and `supabase gen types`) generate from the real database. */
const isGeneratedTypes = (path: string) =>
  /(?:^|\/)src\/integrations\/supabase\/types\.ts$/.test(path);

const KEY = /\s*(?:"([^"]+)"|'([^']+)'|([A-Za-z_$][\w$]*))\??\s*:/y;

/** Keys of the object literal whose "{" is at `open`, e.g. the table names inside `Tables: {`. */
function objectKeys(src: string, open: number): string[] {
  const keys: string[] = [];
  let depth = 0;
  let expectKey = false;
  for (let i = open; i < src.length; i++) {
    const ch = src[i]!;
    // Comments may contain brackets: skip them, keeping the newline that ends a line comment.
    if (ch === '/' && src[i + 1] === '/') {
      const end = src.indexOf('\n', i);
      i = (end === -1 ? src.length : end) - 1;
      continue;
    }
    if (ch === '/' && src[i + 1] === '*') {
      const end = src.indexOf('*/', i + 2);
      i = end === -1 ? src.length : end + 1;
      continue;
    }
    if (depth === 1 && expectKey) {
      KEY.lastIndex = i;
      const m = KEY.exec(src);
      if (m) {
        keys.push((m[1] ?? m[2] ?? m[3])!);
        i = KEY.lastIndex - 1;
        expectKey = false;
        continue;
      }
    }
    if (ch === '{' || ch === '[' || ch === '(') {
      depth++;
      expectKey = depth === 1;
    } else if (ch === '}' || ch === ']' || ch === ')') {
      depth--;
      if (depth === 0) break;
      expectKey = false;
    } else if (depth === 1 && (ch === ',' || ch === ';' || ch === '\n')) {
      expectKey = true;
    } else if (!/\s/.test(ch)) {
      expectKey = false;
    }
  }
  return keys;
}

/** Table names of the `public` schema in a generated types.ts (views and functions excluded). */
export function tablesInGeneratedTypes(content: string): string[] {
  const pub = /(?<![\w$])public\s*:\s*\{/.exec(content);
  if (!pub) return [];
  const publicOpen = pub.index + pub[0].length - 1;
  const tables = /(?<![\w$])Tables\s*:\s*\{/g;
  tables.lastIndex = publicOpen;
  const m = tables.exec(content);
  if (!m) return [];
  // Make sure "Tables" belongs to "public" and not to a later schema.
  if (!objectKeys(content, publicOpen).includes('Tables')) return [];
  return objectKeys(content, m.index + m[0].length - 1);
}

/** Tables in the generated types that no migration creates: their RLS cannot be checked here. */
function tablesOutsideMigrations(
  allFiles: SourceFile[],
  { everCreated }: Replay,
  verified: Set<string>,
): string[] {
  const names = new Set<string>();
  for (const f of allFiles.filter((f) => isGeneratedTypes(f.path))) {
    for (const t of tablesInGeneratedTypes(f.content)) names.add(t);
  }
  return [...names]
    .filter((t) => !everCreated.has(`public.${t}`) && !verified.has(`public.${t}`))
    .sort();
}

const table = (f: Finding) => f.details?.table ?? '';
const tableList = (fs: Finding[]) => bullets(fs.map((f) => `${table(f)} (created in ${at(f)})`));
const enableSql = (fs: Finding[]) =>
  fs.map((f) => `alter table ${table(f)} enable row level security;`).join(' ');

const EXPLAIN_EN =
  'With Supabase, your website talks to the database directly using a public key that anyone ' +
  'can see. Row Level Security (RLS) is what decides who can see or change each row. Your ' +
  'migrations create this table without RLS, so it is probably unprotected: anyone who visits ' +
  'your site could read, change or delete all of its data, not just their own. It is only ' +
  '"probably" because RLS can also be turned on from the Supabase dashboard, and that does not ' +
  'show up in the code.';

const LOOSE_NOTE =
  'If you ran this file in the Supabase SQL editor, this table probably has no RLS.';

/** Loose SQL files may never have run: says so, naming them. */
function withLooseNote(explain: string, fs: Finding[]): string {
  const files = [...new Set(fs.filter((f) => f.details?.loose === 'true').map((f) => f.file))];
  return files.length === 0 ? explain : `${explain}\n${files.join(', ')}: ${LOOSE_NOTE}`;
}

const AUTO_RLS_NOTE =
  'your project has a database trigger that turns RLS on by itself for every new table, so it is ' +
  'probably protected. Tables created before that trigger are not: check it in the Supabase dashboard.';

/** An event trigger probably enabled RLS on some tables: says so, naming them. */
function withAutoRlsNote(explain: string, fs: Finding[]): string {
  const tables = fs.filter((f) => f.details?.autoRls === 'true').map(table);
  return tables.length === 0 ? explain : `${explain}\n${tables.join(', ')}: ${AUTO_RLS_NOTE}`;
}

/**
 * Drizzle migrations count only when they run on the Supabase database: they use its auth schema
 * or RLS, or create a table that the types generated from that database list. Otherwise they may
 * belong to another Postgres database, where RLS does not matter.
 */
function drizzleOnSupabase(drizzle: SourceFile[], allFiles: SourceFile[]): SourceFile[] {
  if (drizzle.length === 0) return [];
  if (drizzle.some((f) => SUPABASE_ONLY.test(prepareSql(f.content).text))) return drizzle;
  const generated = new Set(
    allFiles
      .filter((f) => isGeneratedTypes(f.path))
      .flatMap((f) => tablesInGeneratedTypes(f.content))
      .map((t) => `public.${t}`),
  );
  const creates = drizzle.flatMap(eventsOf).filter((e) => e.kind === 'create');
  return creates.some((e) => generated.has(e.key)) ? drizzle : [];
}

export const supa002: Rule = {
  id: ID,
  severity: 'high', // loose SQL files in supabase/: medium; with a trigger that enables RLS: low
  category: 'supabase',
  appliesTo: (file) => sourceOf(file) !== undefined,
  check: ({ files, allFiles }) => {
    const of = (src: Source) => files.filter((f) => sourceOf(f) === src);
    const migrations = of('migration');
    const autoRls = hasRlsEventTrigger(
      allFiles.filter((f) => f.path.endsWith('.sql') && !NOT_A_MIGRATION.test(f.path)),
    );
    // RLS only matters when the browser talks to the database directly through the Supabase SDK.
    // Plain Postgres projects (Knex, Diesel, Prisma...) or server-only Supabase are not affected.
    // But a mobile app, another repository or plain requests can also use the public key, so tables
    // of a Supabase project without RLS are named as not verified.
    if (!usesSupabaseInBrowser(allFiles)) {
      const state = replay(migrations, of('loose'), drizzleOnSupabase(of('drizzle'), allFiles));
      const tables = findingsOf(state, rlsInDumps(of('dump')), autoRls)
        .filter((f) => f.details?.autoRls !== 'true')
        .map(table)
        .sort();
      if (tables.length === 0) return { findings: [] };
      const details = { tables: tables.join(', ') };
      return { findings: [], coverage: [{ ruleId: ID, key: 'no-browser-client', details }] };
    }
    const drizzle = drizzleOnSupabase(of('drizzle'), allFiles);
    const state = replay(migrations, of('loose'), drizzle);
    const verified = rlsInDumps(of('dump'));
    const findings = findingsOf(state, verified, autoRls);
    if (migrations.length === 0 && drizzle.length === 0) {
      // The generated types still name the real tables: list them, none of them can be checked.
      const tables = tablesOutsideMigrations(allFiles, state, verified);
      return {
        findings,
        coverage: [
          {
            ruleId: ID,
            key: 'no-sql-migrations',
            ...(tables.length > 0 && { details: { tables: tables.join(', ') } }),
          },
        ],
      };
    }
    const outside = tablesOutsideMigrations(allFiles, state, verified);
    return {
      findings,
      ...(outside.length > 0 && {
        coverage: [
          { ruleId: ID, key: 'tables-outside-migrations', details: { tables: outside.join(', ') } },
        ],
      }),
    };
  },
  text: {
    en: {
      title: 'Database table probably without Row Level Security',
      explain: (fs) => withAutoRlsNote(withLooseNote(EXPLAIN_EN, fs), fs),
      fix: () =>
        '1. Check it in the Supabase dashboard: open Table Editor, select the table and see whether it ' +
        'says RLS is enabled (or look at Authentication → Policies). ' +
        '2. Either way, add a new migration that runs: alter table <table> enable row level security; ' +
        '(if it was already on, this just makes your code match the database). ' +
        '3. If the table has no policies yet, add policies that say who can read and write, usually ' +
        '"each user only sees their own rows" (auth.uid() = user_id). ' +
        '4. Test the app while logged in as two different users to check that each one only sees their data.',
      fixPrompt: (fs) =>
        `In my Supabase project, my migrations create these tables without Row Level Security, so ` +
        `anyone with the public anon key can probably read and modify all of their rows:\n${tableList(fs)}\n` +
        `RLS may have been enabled later from the Supabase dashboard, which is not visible in the code. ` +
        `If you can query my database, first check the real state with: ` +
        `select tablename, rowsecurity from pg_tables where schemaname = 'public'; ` +
        `and tell me which of these tables really have RLS off. If you cannot, tell me to check it in ` +
        `the dashboard (Table Editor or Authentication → Policies).\nThen:\n` +
        `1. Create a NEW migration in supabase/migrations (do not edit the old ones) that runs: ` +
        `${enableSql(fs)} This is safe even if RLS is already on.\n` +
        `2. In the same migration, add policies to each table that does not have them yet, so each ` +
        `signed-in user can only select, insert, update and delete their own rows, using auth.uid() ` +
        `and the column that stores the owner (for example user_id). Do not duplicate policies that ` +
        `already exist in the database. If a table has no owner column or should be readable by ` +
        `everyone, ask me who should be allowed to read and write it before writing the policies, ` +
        `and never use "using (true)" for insert, update or delete.\n` +
        `3. Check the frontend code that uses these tables still works with these policies.`,
    },
  },
  coverageText: {
    en: {
      'no-sql-migrations': (note) =>
        'RLS not verified: no SQL migrations found in supabase/migrations, check the Supabase dashboard' +
        (note.details?.tables ? ` (tables in your code: ${note.details.tables})` : ''),
      'tables-outside-migrations': (note) =>
        `I cannot verify the RLS of these tables because they were created outside the migrations ` +
        `(they are in src/integrations/supabase/types.ts), check them in the Supabase dashboard: ` +
        `${note.details?.tables ?? ''}`,
      'no-browser-client': (note) =>
        `your migrations create tables without Row Level Security, but I found no browser ` +
        `code that uses Supabase, so I cannot tell whether anyone can reach them. If an app or ` +
        `another project uses the public (anon) key of this database, they are probably open to ` +
        `everyone: ${note.details?.tables ?? ''}`,
    },
  },
  // Same read-only query for all: it lists every public table with its RLS and policies.
  coverageCheck: {
    en: {
      'no-sql-migrations': rlsCheckSql('en'),
      'tables-outside-migrations': rlsCheckSql('en'),
      'no-browser-client': rlsCheckSql('en'),
    },
  },
};
