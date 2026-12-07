import type { Finding, Rule, SourceFile } from '../../types.js';
import { usesSupabaseInBrowser } from '../shared/client-files.js';
import { at, bullets } from '../shared/prompt.js';
import { rlsCheckSql } from './rls-check-sql.js';
import { hasRlsEventTrigger } from './rls-event-trigger.js';
import { rlsInDoLoops } from './rls-loops.js';
import { IDENT, QUALIFIED, inRanges, lineAt, parseQualified, prepareSql } from './sql.js';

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
  const { text, dollarRanges } = prepareSql(file.content);
  const events: Event[] = [];

  for (const m of text.matchAll(CREATE)) {
    // Ignore temp tables and "create table" inside function bodies.
    if (m[1] || inRanges(m.index, dollarRanges)) continue;
    const { key } = keyOf(m[3]!);
    events.push({
      kind: 'create',
      key,
      name: key,
      ifNotExists: m[2] !== undefined,
      file: file.path,
      line: lineAt(text, m.index),
      index: m.index,
    });
  }
  for (const m of text.matchAll(ALTER_RLS)) {
    events.push({
      kind: 'rls',
      key: keyOf(m[1]!).key,
      enabled: m[2]!.toLowerCase() === 'enable',
      index: m.index,
    });
  }
  // execute format('alter table public.%I enable row level security', t) in a DO loop.
  for (const e of rlsInDoLoops(text, dollarRanges)) events.push({ kind: 'rls', ...e });
  for (const m of text.matchAll(RENAME)) {
    const from = keyOf(m[1]!);
    events.push({
      kind: 'rename',
      key: from.key,
      to: `${from.schema}.${parseQualified(m[2]!).table}`,
      index: m.index,
    });
  }
  for (const m of text.matchAll(DROP)) {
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
      const t = tables.get(e.key);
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
const tableListEs = (fs: Finding[]) => bullets(fs.map((f) => `${table(f)} (creada en ${at(f)})`));
const enableSql = (fs: Finding[]) =>
  fs.map((f) => `alter table ${table(f)} enable row level security;`).join(' ');

const EXPLAIN_EN =
  'With Supabase, your website talks to the database directly using a public key that anyone ' +
  'can see. Row Level Security (RLS) is what decides who can see or change each row. Your ' +
  'migrations create this table without RLS, so it is probably unprotected: anyone who visits ' +
  'your site could read, change or delete all of its data, not just their own. It is only ' +
  '"probably" because RLS can also be turned on from the Supabase dashboard, and that does not ' +
  'show up in the code.';

const EXPLAIN_ES =
  'Con Supabase, tu web habla directamente con la base de datos usando una clave pública que ' +
  'cualquiera puede ver. Row Level Security (RLS) es lo que decide quién puede ver o cambiar ' +
  'cada fila. Tus migraciones crean esta tabla sin RLS, así que probablemente está desprotegida: ' +
  'cualquiera que visite tu web podría leer, cambiar o borrar todos sus datos, no solo los ' +
  'suyos. Decimos "probablemente" porque el RLS también se puede activar desde el panel de ' +
  'Supabase, y eso no se ve en el código.';

const LOOSE_NOTE = {
  en: 'If you ran this file in the Supabase SQL editor, this table probably has no RLS.',
  es: 'Si ejecutaste este fichero en el editor SQL de Supabase, esta tabla probablemente no tiene RLS.',
};

/** Loose SQL files may never have run: says so, naming them. */
function withLooseNote(explain: string, fs: Finding[], lang: 'en' | 'es'): string {
  const files = [...new Set(fs.filter((f) => f.details?.loose === 'true').map((f) => f.file))];
  return files.length === 0 ? explain : `${explain}\n${files.join(', ')}: ${LOOSE_NOTE[lang]}`;
}

const AUTO_RLS_NOTE = {
  en:
    'your project has a database trigger that turns RLS on by itself for every new table, so it is ' +
    'probably protected. Tables created before that trigger are not: check it in the Supabase dashboard.',
  es:
    'tu proyecto tiene un trigger en la base de datos que activa el RLS solo en cada tabla nueva, así ' +
    'que probablemente está protegida. Las tablas creadas antes de ese trigger no lo están: ' +
    'compruébalo en el panel de Supabase.',
};

/** An event trigger probably enabled RLS on some tables: says so, naming them. */
function withAutoRlsNote(explain: string, fs: Finding[], lang: 'en' | 'es'): string {
  const tables = fs.filter((f) => f.details?.autoRls === 'true').map(table);
  return tables.length === 0 ? explain : `${explain}\n${tables.join(', ')}: ${AUTO_RLS_NOTE[lang]}`;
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
    // RLS only matters when the browser talks to the database directly through the Supabase SDK.
    // Plain Postgres projects (Knex, Diesel, Prisma...) or server-only Supabase are not affected.
    if (!usesSupabaseInBrowser(allFiles)) return { findings: [] };
    const of = (src: Source) => files.filter((f) => sourceOf(f) === src);
    const migrations = of('migration');
    const drizzle = drizzleOnSupabase(of('drizzle'), allFiles);
    const state = replay(migrations, of('loose'), drizzle);
    const verified = rlsInDumps(of('dump'));
    const autoRls = hasRlsEventTrigger(
      allFiles.filter((f) => f.path.endsWith('.sql') && !NOT_A_MIGRATION.test(f.path)),
    );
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
      explain: (fs) => withAutoRlsNote(withLooseNote(EXPLAIN_EN, fs, 'en'), fs, 'en'),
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
    es: {
      title: 'Tabla de la base de datos probablemente sin Row Level Security',
      explain: (fs) => withAutoRlsNote(withLooseNote(EXPLAIN_ES, fs, 'es'), fs, 'es'),
      fix: () =>
        '1. Compruébalo en el panel de Supabase: abre Table Editor, selecciona la tabla y mira si ' +
        'indica que el RLS está activado (o revisa Authentication → Policies). ' +
        '2. En cualquier caso, añade una migración nueva que ejecute: alter table <tabla> enable row ' +
        'level security; (si ya estaba activado, así el código coincide con la base de datos). ' +
        '3. Si la tabla aún no tiene políticas, añade políticas que digan quién puede leer y escribir, ' +
        'normalmente "cada usuario solo ve sus filas" (auth.uid() = user_id). ' +
        '4. Prueba la app con dos usuarios distintos para comprobar que cada uno solo ve sus datos.',
      fixPrompt: (fs) =>
        `En mi proyecto de Supabase, mis migraciones crean estas tablas sin Row Level Security, así que ` +
        `probablemente cualquiera con la clave pública anon puede leer y modificar todas sus filas:\n${tableListEs(fs)}\n` +
        `Puede que el RLS se activara después desde el panel de Supabase, y eso no se ve en el código. ` +
        `Si puedes consultar mi base de datos, comprueba primero el estado real con: ` +
        `select tablename, rowsecurity from pg_tables where schemaname = 'public'; ` +
        `y dime cuáles de estas tablas tienen de verdad el RLS desactivado. Si no puedes, dime que lo ` +
        `compruebe en el panel (Table Editor o Authentication → Policies).\nDespués:\n` +
        `1. Crea una migración NUEVA en supabase/migrations (no edites las antiguas) que ejecute: ` +
        `${enableSql(fs)} Es seguro aunque el RLS ya esté activado.\n` +
        `2. En la misma migración, añade políticas a cada tabla que aún no las tenga, para que cada ` +
        `usuario autenticado solo pueda hacer select, insert, update y delete de sus propias filas, ` +
        `usando auth.uid() y la columna que guarda el propietario (por ejemplo user_id). No dupliques ` +
        `políticas que ya existan en la base de datos. Si alguna tabla no tiene columna de propietario ` +
        `o debe poder leerla todo el mundo, pregúntame quién debe poder leer y escribir antes de crear ` +
        `las políticas, y no uses nunca "using (true)" para insert, update o delete.\n` +
        `3. Comprueba que el código del frontend que usa estas tablas sigue funcionando con estas políticas.`,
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
    },
    es: {
      'no-sql-migrations': (note) =>
        'RLS sin verificar: no se han encontrado migraciones SQL en supabase/migrations, revisa el panel de Supabase' +
        (note.details?.tables ? ` (tablas en tu código: ${note.details.tables})` : ''),
      'tables-outside-migrations': (note) =>
        `No puedo verificar el RLS de estas tablas porque se crearon fuera de las migraciones ` +
        `(están en src/integrations/supabase/types.ts), revísalas en el panel de Supabase: ` +
        `${note.details?.tables ?? ''}`,
    },
  },
  // Same read-only query for both: it lists every public table with its RLS and policies.
  coverageCheck: {
    en: { 'no-sql-migrations': rlsCheckSql('en'), 'tables-outside-migrations': rlsCheckSql('en') },
    es: { 'no-sql-migrations': rlsCheckSql('es'), 'tables-outside-migrations': rlsCheckSql('es') },
  },
};
