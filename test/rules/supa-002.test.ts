import { describe, expect, it } from 'vitest';
import {
  supa002,
  tablesInGeneratedTypes,
} from '../../src/rules/supabase/supa-002-tables-without-rls.js';
import { rlsCheckSql } from '../../src/rules/supabase/rls-check-sql.js';
import { prepareSql } from '../../src/rules/supabase/sql.js';
import { scan } from '../../src/scanner.js';
import { runRule } from '../helpers/source.js';

const M1 = 'supabase/migrations/20240101000000_init.sql';
const M2 = 'supabase/migrations/20240102000000_more.sql';

/** A browser file that talks to Supabase, which is what makes RLS matter. */
const BROWSER_CLIENT = {
  'src/lib/supabase.ts': "import { createClient } from '@supabase/supabase-js';",
};

const NO_RLS = 'create table todos (id int);';
const SDK = "import { createClient } from '@supabase/supabase-js';";
/** What the rule answers when it cannot tell whether anyone reaches the tables. */
const NOT_CHECKED = {
  findings: [],
  coverage: [{ ruleId: 'SUPA-002', key: 'no-browser-client', details: { tables: 'public.todos' } }],
};

const tablesWithoutRls = (
  files: Record<string, string>,
  client: Record<string, string> = BROWSER_CLIENT,
) =>
  runRule(supa002, { ...client, ...files }).findings.map(
    (f) => `${f.details?.table} ${f.file}:${f.line}`,
  );

describe('SUPA-002 positives', () => {
  it('reports a table created without RLS, at the create table line', () => {
    expect(tablesWithoutRls({ [M1]: '-- todos\n\ncreate table todos (id int);' })).toEqual([
      `public.todos ${M1}:3`,
    ]);
  });

  it('reports only the tables missing RLS', () => {
    const sql = `
      create table public.a (id int);
      create table public.b (id int);
      alter table public.a enable row level security;`;
    expect(tablesWithoutRls({ [M1]: sql })).toEqual([`public.b ${M1}:3`]);
  });

  it('is case-insensitive and understands quoted names and IF NOT EXISTS', () => {
    expect(
      tablesWithoutRls({ [M1]: 'CREATE TABLE IF NOT EXISTS "public"."Orders" (id int);' }),
    ).toEqual([`public.Orders ${M1}:1`]);
  });

  it('reports a table whose RLS is disabled in a later migration', () => {
    expect(
      tablesWithoutRls({
        [M1]: 'create table t (id int);\nalter table t enable row level security;',
        [M2]: 'alter table public.t disable row level security;',
      }),
    ).toEqual([`public.t ${M1}:1`]);
  });

  it('does not count an RLS statement that is commented out', () => {
    expect(
      tablesWithoutRls({
        [M1]: 'create table t (id int);\n-- alter table t enable row level security;\n/* alter table t enable row level security; */',
      }),
    ).toEqual([`public.t ${M1}:1`]);
  });

  it('follows renamed tables', () => {
    expect(
      tablesWithoutRls({
        [M1]: 'create table old_name (id int);\nalter table old_name rename to new_name;',
      }),
    ).toEqual([`public.new_name ${M1}:1`]);
  });

  it.each([
    'supabase/schema.sql',
    'supabase/schemas/todos.sql',
    'apps/web/supabase/migrations/20240101000000_init.sql',
  ])('also reads %s', (path) => {
    expect(tablesWithoutRls({ [path]: 'create table t (id int);' })).toEqual([
      `public.t ${path}:1`,
    ]);
  });
});

describe('SUPA-002 negatives', () => {
  it('accepts RLS enabled in the same file, with any spacing or case', () => {
    expect(
      tablesWithoutRls({
        [M1]: 'create table todos (id int);\nALTER TABLE\n  public.todos\n  ENABLE ROW LEVEL SECURITY;',
      }),
    ).toEqual([]);
  });

  it('accepts RLS enabled in a later migration, quoted or not', () => {
    expect(
      tablesWithoutRls({
        [M1]: 'create table if not exists "public"."todos" (id int);',
        [M2]: 'alter table public.todos enable row level security;',
      }),
    ).toEqual([]);
  });

  it('accepts ALTER TABLE ONLY / IF EXISTS and multiple actions', () => {
    expect(
      tablesWithoutRls({
        [M1]:
          'create table a (id int);\ncreate table b (id int);\n' +
          'alter table if exists only public.a enable row level security;\n' +
          'alter table b add column x int, enable row level security;',
      }),
    ).toEqual([]);
  });

  it('accepts RLS enabled inside a DO block', () => {
    expect(
      tablesWithoutRls({
        [M1]: 'create table t (id int);\ndo $$ begin\n  alter table t enable row level security;\nend $$;',
      }),
    ).toEqual([]);
  });

  it('ignores tables outside the public schema', () => {
    expect(
      tablesWithoutRls({
        [M1]: 'create table private.secrets (id int);\ncreate table auth.x (id int);',
      }),
    ).toEqual([]);
  });

  it('ignores temporary tables', () => {
    expect(
      tablesWithoutRls({
        [M1]: 'create temp table scratch (id int);\ncreate temporary table s2 (id int);',
      }),
    ).toEqual([]);
  });

  it('ignores dropped tables, including lists with CASCADE', () => {
    expect(
      tablesWithoutRls({
        [M1]: 'create table a (id int);\ncreate table b (id int);',
        [M2]: 'drop table if exists public.a, b cascade;',
      }),
    ).toEqual([]);
  });

  it('ignores "create table" inside comments, strings and function bodies', () => {
    const sql = `
      -- create table commented (id int);
      /* create table block_commented (id int); */
      insert into logs (msg) values ('create table in_a_string (id int)');
      create function f() returns void language plpgsql as $fn$
      begin
        create table inside_function (id int);
      end $fn$;`;
    expect(tablesWithoutRls({ [M1]: sql })).toEqual([]);
  });

  it('ignores "create table" inside a quoted name, such as a policy name', () => {
    const sql = `
      create table public.items (id int);
      alter table public.items enable row level security;
      create policy "Users can create table rows for their lists" on public.items
        for insert with check (true);
      create policy "Admins can alter table rows" on public.items for update using (true);`;
    expect(tablesWithoutRls({ [M1]: sql })).toEqual([]);
    // A real create table with a quoted name is still read.
    expect(tablesWithoutRls({ [M1]: 'create table "My Items" (id int);' })).toEqual([
      `public.My Items ${M1}:1`,
    ]);
  });

  it.each([
    'docs/example.sql',
    'supabase/migrations_backup/20240101000000_init.sql',
    'supabase/backup/20240101000000_init.sql',
    'supabase/migrations/old-backup/001.sql',
    'supabase/Backups/setup.sql',
    'backup/schema.sql',
    'docs/schema.sql',
    'db/migrations/001.sql',
    'migrations/001.sql',
    'prisma/migrations/20240101000000_init/migration.sql',
    'server/prisma/migrations/20240101000000_init/migration.sql',
    'supabase/rollbacks/20240101000000_init.sql',
    'supabase/migrations/rollback/20240101000000_init.sql',
    'supabase/tests/rls.sql',
    'supabase/migrations/tests/rls.sql',
    'tests/fixtures/supabase/migrations/001.sql',
  ])('ignores %s, which is not a Supabase migration', (path) => {
    expect(tablesWithoutRls({ [path]: 'create table t (id int);' })).toEqual([]);
  });
});

describe('SUPA-002 loose SQL files in supabase/ and schema dumps', () => {
  it.each(['supabase/RUN_ME_pending.sql', 'supabase/setup.sql', 'supabase/seed.sql'])(
    'reports tables of %s as medium',
    (path) => {
      const res = runRule(supa002, {
        ...BROWSER_CLIENT,
        [M1]: 'select 1;',
        [path]: 'create table t (id int);',
      });
      expect(res.findings).toHaveLength(1);
      expect(res.findings[0]).toMatchObject({ file: path, severity: 'medium' });
    },
  );

  it('explains that the file may have been run by hand', () => {
    const { findings } = runRule(supa002, {
      ...BROWSER_CLIENT,
      [M1]: 'create table a (id int);',
      'supabase/RUN_ME.sql': 'create table b (id int);',
    });
    const e = supa002.text.en.explain;
    expect(typeof e === 'function' && e(findings)).toContain(
      '\nsupabase/RUN_ME.sql: If you ran this file in the Supabase SQL editor, this table probably has no RLS.',
    );
  });

  it('keeps a table created by a migration at high, even if a loose file creates it again', () => {
    const res = runRule(supa002, {
      ...BROWSER_CLIENT,
      [M1]: 'create table if not exists t (id int);',
      'supabase/RUN_ME.sql': 'create table if not exists t (id int);',
    });
    expect(res.findings).toEqual([
      expect.objectContaining({ file: M1, line: 1, details: { table: 'public.t' } }),
    ]);
    expect(res.findings[0]?.severity).toBeUndefined();
  });

  it('accepts RLS enabled in a loose file for a migration table', () => {
    expect(
      tablesWithoutRls({
        [M1]: 'create table t (id int);',
        'supabase/fix_rls.sql': 'alter table t enable row level security;',
      }),
    ).toEqual([]);
  });

  it('still warns about missing migrations when there are only loose files', () => {
    const res = runRule(supa002, {
      ...BROWSER_CLIENT,
      'supabase/setup.sql': 'create table t (id int);',
    });
    expect(res.findings).toHaveLength(1);
    expect(res.coverage).toEqual([{ ruleId: 'SUPA-002', key: 'no-sql-migrations' }]);
  });

  it.each(['supabase_export.sql', 'supabase_export_2026.sql', 'schema.sql'])(
    'does not report tables that the root dump %s shows with RLS enabled',
    (dump) => {
      const res = runRule(supa002, {
        ...BROWSER_CLIENT,
        [M1]: 'create table vouchers (id int);\ncreate table emails (id int);',
        [dump]:
          'CREATE TABLE public.vouchers (id integer);\nCREATE TABLE public.emails (id integer);\n' +
          'ALTER TABLE public.vouchers ENABLE ROW LEVEL SECURITY;',
      });
      expect(res.findings.map((f) => f.details?.table)).toEqual(['public.emails']);
    },
  );

  it('a dump never adds findings by itself, and a dump in a subfolder does not count', () => {
    expect(
      tablesWithoutRls({ [M1]: 'select 1;', 'schema.sql': 'create table t (id int);' }),
    ).toEqual([]);
    expect(
      tablesWithoutRls({
        [M1]: 'create table t (id int);',
        'docs/schema.sql': 'alter table t enable row level security;',
      }),
    ).toEqual([`public.t ${M1}:1`]);
  });

  it('a dump with RLS enabled also verifies tables outside the migrations', () => {
    const res = runRule(supa002, {
      ...BROWSER_CLIENT,
      [TYPES]: generatedTypes(['vouchers', 'emails']),
      [M1]: 'select 1;',
      'supabase_export.sql': 'ALTER TABLE ONLY public.vouchers ENABLE ROW LEVEL SECURITY;',
    });
    expect(res.coverage?.[0]?.details).toEqual({ tables: 'emails' });
  });
});

describe('SUPA-002 only applies when Supabase is used from browser code', () => {
  it.each([
    ['supabase-js import', { 'src/db.ts': "import { createClient } from '@supabase/supabase-js'" }],
    [
      '@supabase/ssr browser client',
      { 'lib/client.ts': "import { createBrowserClient } from '@supabase/ssr';" },
    ],
    ['require()', { 'src/db.js': "const { createClient } = require('@supabase/supabase-js');" }],
    ['dynamic import', { 'src/db.js': "const sb = await import('@supabase/supabase-js');" }],
    [
      'CDN module import',
      { 'src/db.js': "import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';" },
    ],
    [
      'CDN script tag',
      {
        'index.html':
          '<script src="https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2"></script>',
      },
    ],
    [
      'client from the older auth-helpers',
      {
        'app/page.tsx':
          "import { createClientComponentClient } from '@supabase/auth-helpers-nextjs';",
      },
    ],
    [
      'client in the root folder, imported with an alias',
      {
        'supabase.ts': "import { createClient } from '@supabase/supabase-js';",
        'app/index.tsx': "import { supabase } from '@/supabase';",
      },
    ],
  ])('checks migrations with a %s', (_name, client) => {
    expect(tablesWithoutRls({ [M1]: NO_RLS }, client)).toEqual([`public.todos ${M1}:1`]);
  });

  it('ignores a Knex project with plain Postgres migrations', () => {
    const files = {
      'knexfile.js': "module.exports = { client: 'pg', connection: process.env.DATABASE_URL };",
      'src/db.js': "const knex = require('knex')(require('../knexfile'));",
      'migrations/20240101_init.sql': NO_RLS,
    };
    expect(runRule(supa002, files)).toEqual({ findings: [] });
  });

  it('ignores a Diesel (Rust) project', () => {
    const files = {
      'Cargo.toml': '[dependencies]\ndiesel = { version = "2", features = ["postgres"] }',
      'src/main.rs': 'use diesel::prelude::*;',
      'migrations/2024-01-01-000000_create_todos/up.sql': NO_RLS,
    };
    expect(runRule(supa002, files)).toEqual({ findings: [] });
  });

  it('does not report Supabase used only from the server, but says it was not checked', () => {
    const files = {
      'package.json': '{ "dependencies": { "@supabase/supabase-js": "^2.45.0" } }',
      'supabase/functions/admin/index.ts':
        "import { createClient } from 'npm:@supabase/supabase-js@2';",
      'server/db.ts': "import { createClient } from '@supabase/supabase-js';",
      'app/api/todos/route.ts': "import { createServerClient } from '@supabase/ssr';",
      [M1]: NO_RLS,
    };
    expect(runRule(supa002, files)).toEqual(NOT_CHECKED);
    const withoutMigrations = Object.fromEntries(
      Object.entries(files).filter(([path]) => path !== M1),
    );
    expect(runRule(supa002, withoutMigrations)).toEqual({ findings: [] });
  });

  it('ignores Supabase used as plain Postgres through Prisma or Drizzle', () => {
    const files = {
      'prisma/schema.prisma': 'datasource db { provider = "postgresql" url = env("DATABASE_URL") }',
      'src/lib/db.ts':
        "import { PrismaClient } from '@prisma/client';\nimport { drizzle } from 'drizzle-orm/postgres-js';",
      'supabase/migrations/20240101000000_init.sql': NO_RLS,
    };
    expect(runRule(supa002, files)).toEqual(NOT_CHECKED);
  });

  it('ignores a mention of the package that is not an import', () => {
    expect(
      tablesWithoutRls(
        { [M1]: NO_RLS },
        { 'src/notes.ts': '// TODO: maybe use @supabase/supabase-js later' },
      ),
    ).toEqual([]);
  });
});

describe('SUPA-002 when it finds no code that uses Supabase from the website', () => {
  const note = (files: Record<string, string>) => runRule(supa002, files).coverage?.[0];

  it.each([
    ['a client in a folder that looks like a server', { 'src/api/client.ts': SDK }],
    ['plain requests to the REST API', { 'src/a.ts': 'fetch(`${url}/rest/v1/todos`)' }],
    [
      'a mobile app',
      { 'lib/main.dart': "import 'package:supabase_flutter/supabase_flutter.dart';" },
    ],
    ['no code at all', {}],
  ])('names the tables without RLS instead of staying quiet: %s', (_name, files) => {
    const res = runRule(supa002, { ...files, [M1]: NO_RLS });
    expect(res).toEqual(NOT_CHECKED);
  });

  it('stays quiet when every table has RLS or none is public', () => {
    const rls = 'alter table todos enable row level security;';
    expect(note({ [M1]: `${NO_RLS}\n${rls}` })).toBeUndefined();
    expect(note({ [M1]: 'create table private.t (id int);' })).toBeUndefined();
  });

  it('stays quiet about the migrations of other databases', () => {
    expect(note({ 'prisma/migrations/1/migration.sql': NO_RLS })).toBeUndefined();
    expect(note({ 'drizzle/0000_init.sql': NO_RLS })).toBeUndefined();
  });

  it('counts the Drizzle migrations of the Supabase database', () => {
    const files = { 'app/api/t/route.ts': SDK, [M1]: NO_RLS };
    const rls = 'alter table "todos" enable row level security;';
    expect(runRule(supa002, { ...files, 'drizzle/0000.sql': rls })).toEqual({ findings: [] });
    const drizzle = 'create table todos (id int, u uuid default auth.uid());';
    expect(runRule(supa002, { 'drizzle/0000.sql': drizzle })).toEqual(NOT_CHECKED);
  });

  it('names the tables of loose SQL files too', () => {
    expect(runRule(supa002, { 'supabase/setup.sql': NO_RLS })).toEqual(NOT_CHECKED);
  });

  it('says which tables and gives the SQL to check them', () => {
    const text = supa002.coverageText!.en['no-browser-client'];
    const message = typeof text === 'function' ? text(NOT_CHECKED.coverage[0]!) : text;
    expect(message).toContain('public.todos');
    expect(supa002.coverageCheck?.en['no-browser-client']).toBe(rlsCheckSql('en'));
  });
});

describe('SUPA-002 tables created inside a DO block', () => {
  const block = (body: string) => `do $$ begin ${body} end $$;`;

  it.each([
    [
      'ignoring a duplicate',
      'create table public.todos (id int); exception when others then null;',
    ],
    ['inside an if', "if to_regclass('todos') is null then create table todos (id int); end if;"],
  ])('reports them: %s', (_name, body) => {
    expect(tablesWithoutRls({ [M1]: block(body) })).toEqual([`public.todos ${M1}:1`]);
    expect(
      tablesWithoutRls({ [M1]: `${block(body)}\nalter table todos enable row level security;` }),
    ).toEqual([]);
  });

  it.each([
    ['a create in a string that is run', "execute 'create table public.todos (id int)';"],
    [
      'RLS only in a comment',
      'create table todos (id int); -- TODO: alter table todos enable row level security;\n',
    ],
  ])('reports them: %s', (_name, body) => {
    expect(tablesWithoutRls({ [M1]: block(body) })).toEqual([`public.todos ${M1}:1`]);
  });

  it.each([
    [
      'a name that is only known when it runs',
      "execute 'create table if not exists events_' || m || ' (id int)'; execute 'create table public.' || quote_ident(m);",
    ],
    [
      'RLS turned on with format in the same condition',
      "if x then create table todos (id int); execute format('alter table %I enable row level security', 'todos'); end if;",
    ],
  ])('does not report %s', (_name, body) => {
    expect(tablesWithoutRls({ [M1]: block(body) })).toEqual([]);
  });

  it('knows a DO block with a long comment before its body', () => {
    const sql = `${NO_RLS}\ndo /* ${'x'.repeat(200)} */ $$ begin drop table todos; end $$;`;
    expect(tablesWithoutRls({ [M1]: sql })).toEqual([]);
  });

  it('does not count a drop inside a function, which may never be called', () => {
    const f = 'create function f() returns void as $$ begin drop table if exists todos; end $$;';
    expect(tablesWithoutRls({ [M1]: `${NO_RLS}\n${f}` })).toEqual([`public.todos ${M1}:1`]);
  });

  it('takes a short time with thousands of tables', () => {
    const many = Array.from({ length: 15_000 }, (_, i) => `create table t${i} (id int);`);
    const start = performance.now();
    expect(tablesWithoutRls({ [M1]: block(many.join('\n')) })).toHaveLength(15_000);
    expect(performance.now() - start).toBeLessThan(5000);
  });

  it('understands a quoted language', () => {
    const sql = "do language 'plpgsql' $$ begin create table todos (id int); end $$;";
    expect(tablesWithoutRls({ [M1]: sql })).toEqual([`public.todos ${M1}:1`]);
  });

  it.each([
    "execute format('alter table %I enable row level security', 'todos');",
    "execute format('alter table %I.%I enable row level security', 'public', 'todos');",
    "execute 'alter table todos enable row level security';",
  ])('counts RLS turned on for one table: %s', (rls) => {
    expect(tablesWithoutRls({ [M1]: block(`create table todos (id int); ${rls}`) })).toEqual([]);
  });

  it('keeps the RLS that an earlier migration turned on', () => {
    const rls = `${NO_RLS}\nalter table todos enable row level security;`;
    const again = block('create table todos (id int); exception when others then null;');
    expect(tablesWithoutRls({ [M1]: rls, [M2]: again })).toEqual([]);
  });

  it.each([
    [
      'a function body',
      'create function f() returns void as $$ begin create table t (id int); end $$ language plpgsql;',
    ],
    ['a comment', block('-- create table t (id int);\n null;')],
    ['a string', block("raise notice 'create table t (id int)';")],
    ['a temporary table', block('create temp table t (id int);')],
  ])('ignores %s', (_name, sql) => {
    expect(tablesWithoutRls({ [M1]: sql })).toEqual([]);
  });
});

describe('SUPA-002 SQL that used to hide the tables after it', () => {
  it.each([
    ['an escape string', "insert into a values (E'Don\\'t share');"],
    ['an escape string that ends in a backslash', "insert into a values (e'C:\\\\');"],
    ['a normal string that ends in a backslash', "insert into a values ('C:\\');"],
    ['a path in a comment', '/* used by supabase/functions/*.ts */'],
    ['a nested comment', "/* out /* in */ it's */"],
  ])('%s', (_name, sql) => {
    expect(tablesWithoutRls({ [M1]: `${sql}\n${NO_RLS}` })).toEqual([`public.todos ${M1}:2`]);
  });
});

describe('SUPA-002 coverage', () => {
  it('warns that RLS was not verified when a Supabase project has no SQL migrations', () => {
    const res = runRule(supa002, {
      'package.json': '{ "dependencies": { "@supabase/supabase-js": "^2.0.0" } }',
      ...BROWSER_CLIENT,
    });
    expect(res.findings).toEqual([]);
    expect(res.coverage).toEqual([{ ruleId: 'SUPA-002', key: 'no-sql-migrations' }]);
    const en = supa002.coverageText?.en['no-sql-migrations'];
    expect(typeof en === 'function' && en(res.coverage![0]!)).toBe(
      'RLS not verified: no SQL migrations found in supabase/migrations, check the Supabase dashboard',
    );
  });

  it('warns when the only SQL files are not Supabase migrations', () => {
    const res = runRule(supa002, {
      ...BROWSER_CLIENT,
      'server/prisma/migrations/1_init/migration.sql': 'create table t (id int);',
    });
    expect(res).toEqual({
      findings: [],
      coverage: [{ ruleId: 'SUPA-002', key: 'no-sql-migrations' }],
    });
  });

  it('does not warn when there are migrations', () => {
    const res = runRule(supa002, {
      ...BROWSER_CLIENT,
      [M1]: 'create table t (id int);\nalter table t enable row level security;',
    });
    expect(res.coverage ?? []).toEqual([]);
  });

  it('does not warn in projects that do not use Supabase from the browser', () => {
    const res = runRule(supa002, { 'package.json': '{ "dependencies": { "react": "^18" } }' });
    expect(res.coverage ?? []).toEqual([]);
  });
});

const TYPES = 'src/integrations/supabase/types.ts';

/** A trimmed-down types.ts as generated by Lovable / `supabase gen types typescript`. */
const generatedTypes = (
  tables: string[],
) => `export type Json = string | number | { [key: string]: Json }

export type Database = {
  __InternalSupabase: {
    PostgrestVersion: "13.0.4"
  }
  graphql_public: {
    Tables: {
      graphql_only: {
        Row: { id: string }
      }
    }
  }
  public: {
    Tables: {
${tables
  .map(
    (t) => `      ${t}: {
        Row: {
          id: string
          owner: { nested: string } | null
        }
        Insert: {
          id?: string
        }
        Update: {
          id?: string
        }
        Relationships: [
          {
            foreignKeyName: "fk"
            columns: ["owner"]
          },
        ]
      }`,
  )
  .join('\n')}
    }
    Views: {
      some_view: {
        Row: { id: string }
      }
    }
    Functions: {
      has_role: { Args: { _role: string }; Returns: boolean }
    }
    Enums: {
      app_role: "admin" | "user"
    }
  }
}

export const Constants = {
  public: {
    Enums: { app_role: ["admin", "user"] },
  },
} as const
`;

describe('SUPA-002 tables in src/integrations/supabase/types.ts', () => {
  it('reads only the table names of the public schema', () => {
    expect(tablesInGeneratedTypes(generatedTypes(['profiles', '"user-settings"']))).toEqual([
      'profiles',
      'user-settings',
    ]);
  });

  it('skips comments, even with brackets inside', () => {
    const types =
      'export type Database = {\n  public: {\n    Tables: {\n' +
      '      // === PROFILES (main) {\n      profiles: {\n        Row: { id: string }\n      }\n' +
      '      /* ORDERS ( */\n      orders: {\n        Row: { id: string } // note }\n      }\n' +
      '    }\n  }\n}\n';
    expect(tablesInGeneratedTypes(types)).toEqual(['profiles', 'orders']);
  });

  it('understands an empty Tables block and files without a public schema', () => {
    expect(
      tablesInGeneratedTypes(
        'export type Database = { public: { Tables: { [_ in never]: never }; Views: {} } }',
      ),
    ).toEqual([]);
    expect(tablesInGeneratedTypes('export const x = 1;')).toEqual([]);
  });

  it('warns about the tables that no migration creates, listing them', () => {
    const res = runRule(supa002, {
      ...BROWSER_CLIENT,
      [TYPES]: generatedTypes(['profiles', 'orders', 'audit_log']),
      [M1]: 'create table profiles (id int);\nalter table profiles enable row level security;',
    });
    expect(res.findings).toEqual([]);
    expect(res.coverage).toEqual([
      {
        ruleId: 'SUPA-002',
        key: 'tables-outside-migrations',
        details: { tables: 'audit_log, orders' },
      },
    ]);
    const en = supa002.coverageText?.en['tables-outside-migrations'];
    expect(typeof en === 'function' && en(res.coverage![0]!)).toBe(
      'I cannot verify the RLS of these tables because they were created outside the migrations ' +
        '(they are in src/integrations/supabase/types.ts), check them in the Supabase dashboard: ' +
        'audit_log, orders',
    );
  });

  it('still reports the migration tables without RLS next to the warning', () => {
    const res = runRule(supa002, {
      ...BROWSER_CLIENT,
      [TYPES]: generatedTypes(['todos', 'orders']),
      [M1]: 'create table todos (id int);',
    });
    expect(res.findings.map((f) => f.details?.table)).toEqual(['public.todos']);
    expect(res.coverage?.[0]?.details).toEqual({ tables: 'orders' });
  });

  it('does not warn when every table is created by a migration, renamed or dropped later', () => {
    const res = runRule(supa002, {
      ...BROWSER_CLIENT,
      'apps/web/src/integrations/supabase/types.ts': generatedTypes(['todos', 'notes', 'legacy']),
      'apps/web/supabase/migrations/1_init.sql':
        'create table "public"."todos" (id int);\ncreate table old_notes (id int);\n' +
        'alter table old_notes rename to notes;\ncreate table legacy (id int);',
      'apps/web/supabase/migrations/2_more.sql':
        'alter table todos enable row level security;\nalter table notes enable row level security;\n' +
        'drop table legacy;',
    });
    expect(res).toEqual({ findings: [] });
  });

  it('does not count tables created in SQL that is not a migration', () => {
    const res = runRule(supa002, {
      ...BROWSER_CLIENT,
      [TYPES]: generatedTypes(['orders']),
      [M1]: 'select 1;',
      'supabase/tests/orders.sql': 'create table orders (id int);',
    });
    expect(res.coverage?.[0]?.details).toEqual({ tables: 'orders' });
  });

  it('keeps the no-migrations warning alone when there are no migrations, naming the tables', () => {
    const res = runRule(supa002, {
      ...BROWSER_CLIENT,
      [TYPES]: generatedTypes(['orders', 'profiles']),
    });
    expect(res.coverage).toEqual([
      { ruleId: 'SUPA-002', key: 'no-sql-migrations', details: { tables: 'orders, profiles' } },
    ]);
    const en = supa002.coverageText?.en['no-sql-migrations'];
    expect(typeof en === 'function' && en(res.coverage![0]!)).toBe(
      'RLS not verified: no SQL migrations found in supabase/migrations, check the Supabase ' +
        'dashboard (tables in your code: orders, profiles)',
    );
  });

  it('offers the same read-only SQL check for both warnings', () => {
    const check = supa002.coverageCheck?.en;
    expect(check?.['no-sql-migrations']).toBe(rlsCheckSql('en'));
    expect(check?.['tables-outside-migrations']).toBe(rlsCheckSql('en'));
  });

  it('does not warn when Supabase is not used from the browser', () => {
    const res = runRule(supa002, {
      [TYPES]: generatedTypes(['orders']),
      [M1]: 'create table todos (id int);\nalter table todos enable row level security;',
    });
    expect(res).toEqual({ findings: [] });
  });

  it('ignores a types.ts somewhere else', () => {
    const res = runRule(supa002, {
      ...BROWSER_CLIENT,
      'src/types.ts': generatedTypes(['orders']),
      [M1]: 'select 1;',
    });
    expect(res.coverage ?? []).toEqual([]);
  });
});

describe('SUPA-002 texts', () => {
  it('says the problem is probable and starts the fix by checking the dashboard', () => {
    const { findings } = runRule(supa002, { ...BROWSER_CLIENT, [M1]: 'create table t (id int);' });
    const en = supa002.text.en;
    expect(en.title).toMatch(/probably/);
    const explain = typeof en.explain === 'function' ? en.explain(findings) : en.explain;
    expect(explain).toMatch(/dashboard/);
    expect(en.fix(findings)).toMatch(/^1\. Check it in the Supabase dashboard/);
    expect(en.fixPrompt(findings)).toMatch(/dashboard/);
  });

  it('a single fixPrompt lists every table and location', () => {
    const { findings } = runRule(supa002, {
      ...BROWSER_CLIENT,
      [M1]: 'create table todos (id int);\ncreate table notes (id int);',
    });
    const prompt = supa002.text.en.fixPrompt(findings);
    expect(prompt).toContain(`public.todos`);
    expect(prompt).toContain(`${M1}:1`);
    expect(prompt).toContain(`${M1}:2`);
    expect(prompt).toContain('alter table public.todos enable row level security;');
    expect(prompt).toContain('alter table public.notes enable row level security;');
  });
});

describe('prepareSql', () => {
  it('keeps line numbers when blanking comments and strings', () => {
    const sql = "-- QQ1\n/* QQ2\nQQ3 */\nselect 'QQ4\nQQ5';\ncreate table t();";
    const { text } = prepareSql(sql);
    expect(text.split('\n')).toHaveLength(sql.split('\n').length);
    expect(text).not.toContain('QQ');
    expect(text.split('\n')[5]).toBe('create table t();');
  });
});

describe('SUPA-002 on the fixtures', () => {
  it('finds only the todos table in the vulnerable fixture', async () => {
    const res = await scan('test/fixtures/vulnerable-vite-supabase', [supa002]);
    expect(res.findings.map((f) => `${f.details?.table} ${f.file}:${f.line}`)).toEqual([
      'public.todos supabase/migrations/20240101000000_init.sql:13',
    ]);
    expect(res.coverage).toEqual([]);
  });

  it('finds nothing in the clean fixture (RLS enabled in a later migration)', async () => {
    const res = await scan('test/fixtures/clean-vite-supabase', [supa002]);
    expect(res.findings).toEqual([]);
    expect(res.coverage).toEqual([]);
  });
});

describe('SUPA-002 RLS enabled in a loop of a DO block', () => {
  const tables =
    'create table alpha (id int);\ncreate table beta (id int);\ncreate table gamma (id int);\n';

  it('accepts foreach over an array literal, with or without a schema in the format', () => {
    for (const target of ['public.%I', '%I', '%I.%I']) {
      const args = target === '%I.%I' ? "'public', t" : 't';
      const sql =
        tables +
        `do $$ declare t text; begin\n` +
        `  foreach t in array array['alpha', 'beta'] loop\n` +
        `    execute format('alter table ${target} enable row level security', ${args});\n` +
        `  end loop;\nend $$;`;
      expect(tablesWithoutRls({ [M1]: sql }), target).toEqual([`public.gamma ${M1}:3`]);
    }
  });

  it('accepts an upper-case ARRAY[...] with casts and a declared list variable', () => {
    const literal =
      tables +
      `DO $$ DECLARE t TEXT; BEGIN\n  FOREACH t IN ARRAY ARRAY['alpha'::text, 'beta', 'gamma']::text[] LOOP\n` +
      `    EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', t);\n  END LOOP;\nEND $$;`;
    expect(tablesWithoutRls({ [M1]: literal })).toEqual([]);
    const declared =
      tables +
      `do $$\ndeclare\n  names text[] := ARRAY['alpha', 'gamma'];\n  t text;\nbegin\n` +
      `  foreach t in array names loop\n` +
      `    execute format('alter table public.%I enable row level security;', t);\n` +
      `  end loop;\nend $$;`;
    expect(tablesWithoutRls({ [M1]: declared })).toEqual([`public.beta ${M1}:2`]);
  });

  it('accepts a loop over select * from (values ...) using rec.column', () => {
    const sql =
      tables +
      `do $$ declare r record; begin\n` +
      `  for r in select * from (values ('alpha', 'owner_id'), ('beta', 'user_id')) as v(table_name, owner_col) loop\n` +
      `    execute format('alter table public.%I enable row level security', r.table_name);\n` +
      `    execute format('create policy "own rows" on public.%I using (auth.uid() = %I)', r.table_name, r.owner_col);\n` +
      `  end loop;\nend $$;`;
    expect(tablesWithoutRls({ [M1]: sql })).toEqual([`public.gamma ${M1}:3`]);
  });

  it('accepts the loop in a later migration and with other statements in the loop', () => {
    const loop =
      `do $$ declare t text; begin\n  foreach t in array array['alpha', 'beta', 'gamma'] loop\n` +
      `    execute format('drop policy if exists "read" on public.%I', t);\n` +
      `    execute format('alter table public.%I enable row level security', t);\n` +
      `  end loop;\nend $$;`;
    expect(tablesWithoutRls({ [M1]: tables, [M2]: loop })).toEqual([]);
  });

  it('accepts the alter table among other statements in the same format string', () => {
    const sql =
      tables +
      `do $$ declare t text; begin foreach t in array array['alpha', 'beta'] loop\n` +
      `  execute format('grant select on public.%I to authenticated; grant all on public.%I to service_role; ` +
      `alter table public.%I enable row level security;', t, t, t);\nend loop; end $$;`;
    expect(tablesWithoutRls({ [M1]: sql })).toEqual([`public.gamma ${M1}:3`]);
  });

  it('gives each statement of the format string its own arguments', () => {
    // The alter table takes the second argument, which is not the loop variable.
    const sql =
      tables +
      `do $$ declare t text; u text := 'beta'; begin foreach t in array array['alpha'] loop\n` +
      `  execute format('grant select on public.%I to anon; alter table public.%I enable row level security', t, u);\n` +
      `end loop; end $$;`;
    expect(tablesWithoutRls({ [M1]: sql })).toHaveLength(3);
    // Fewer arguments than placeholders, or positional ones: not understood.
    for (const exec of [
      `execute format('grant select on public.%I to anon; alter table public.%I enable row level security', t);`,
      `execute format('alter table public.%1$I enable row level security; grant select on public.%1$I to anon', t);`,
    ]) {
      const loop = `do $$ declare t text; begin foreach t in array array['alpha'] loop ${exec} end loop; end $$;`;
      expect(tablesWithoutRls({ [M1]: tables + loop }), exec).toHaveLength(3);
    }
  });

  it('keeps reporting a table that is not in the list', () => {
    const sql =
      tables +
      `do $$ declare t text; begin foreach t in array array['alpha'] loop\n` +
      `  execute format('alter table public.%I enable row level security', t);\nend loop; end $$;`;
    expect(tablesWithoutRls({ [M1]: sql })).toEqual([
      `public.beta ${M1}:2`,
      `public.gamma ${M1}:3`,
    ]);
  });

  it('does not count a loop that only creates policies', () => {
    const sql =
      tables +
      `do $$ declare t text; begin foreach t in array array['alpha', 'beta', 'gamma'] loop\n` +
      `  execute format('create policy "read" on public.%I for select using (true)', t);\nend loop; end $$;`;
    expect(tablesWithoutRls({ [M1]: sql })).toHaveLength(3);
  });

  it('a disable inside a later loop turns RLS off again', () => {
    const loop = (action: string) =>
      `do $$ declare t text; begin foreach t in array array['alpha', 'beta', 'gamma'] loop\n` +
      `  execute format('alter table public.%I ${action} row level security', t);\nend loop; end $$;\n`;
    expect(tablesWithoutRls({ [M1]: tables + loop('enable'), [M2]: loop('disable') })).toEqual([
      `public.alpha ${M1}:1`,
      `public.beta ${M1}:2`,
      `public.gamma ${M1}:3`,
    ]);
  });

  it('accepts a loop over every table of the public schema, for the tables that exist by then', () => {
    const loops = [
      `do $$ declare t text; begin\n` +
        `  for t in select tablename from pg_tables where schemaname = 'public' loop\n` +
        `    execute format('alter table public.%I enable row level security', t);\n` +
        `  end loop;\nend $$;\n`,
      `DO $$ DECLARE r record; BEGIN\n` +
        `  FOR r IN SELECT * FROM pg_catalog.pg_tables WHERE schemaname='public' LOOP EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY',r.tablename); END LOOP;\n` +
        `END $$;\n`,
      `do $$ declare r record; begin\n` +
        `  for r in select table_name from information_schema.tables\n` +
        `      where table_schema = 'public' and table_type = 'BASE TABLE' loop\n` +
        `    execute format('alter table %I.%I enable row level security', 'public', r.table_name);\n` +
        `  end loop;\nend $$;\n`,
    ];
    for (const loop of loops) {
      expect(tablesWithoutRls({ [M1]: tables, [M2]: loop }), loop).toEqual([]);
      // A table created after the loop is not covered by it.
      expect(
        tablesWithoutRls({ [M1]: tables + loop + 'create table delta (id int);' }),
        loop,
      ).toEqual([`public.delta ${M1}:${(tables + loop).split('\n').length}`]);
    }
  });

  it('a loop over every public table that disables RLS turns it off again', () => {
    const sql =
      tables +
      `alter table alpha enable row level security;\n` +
      `do $$ declare t text; begin for t in select tablename from pg_tables where schemaname = 'public' loop\n` +
      `execute format('alter table public.%I disable row level security', t); end loop; end $$;`;
    expect(tablesWithoutRls({ [M1]: sql })).toHaveLength(3);
  });

  it('does not guess the tables of a loop over any other query', () => {
    const queries = [
      `select tablename from pg_tables where schemaname = 'public' and tablename like 'app_%'`,
      `select tablename from pg_tables where schemaname <> 'auth'`,
      `select table_name from information_schema.columns where table_schema = 'public' and column_name = 'tenant_id'`,
      `select * from information_schema.tables`,
      `select tablename from pg_tables where schemaname = 'public' limit 1`,
    ];
    for (const q of queries) {
      const sql =
        tables +
        `do $$ declare r record; begin\n` +
        `  for r in ${q} loop\n` +
        `    execute format('alter table public.%I enable row level security', r.tablename);\n` +
        `    execute format('alter table public.%I enable row level security', r.table_name);\n` +
        `  end loop;\nend $$;`;
      expect(tablesWithoutRls({ [M1]: sql }), q).toHaveLength(3);
    }
  });

  it('skips loops it cannot read safely', () => {
    const cases = [
      // a function body only runs when the function is called
      `create function f() returns void language plpgsql as $$ declare t text; begin\n` +
        `foreach t in array array['alpha'] loop execute format('alter table public.%I enable row level security', t); end loop; end $$;`,
      // the execute is conditional
      `do $$ declare t text; begin foreach t in array array['alpha'] loop\n` +
        `if t <> 'x' then execute format('alter table public.%I enable row level security', t); end if; end loop; end $$;`,
      // the format argument is not the loop variable
      `do $$ declare t text; u text := 'beta'; begin foreach t in array array['alpha'] loop\n` +
        `execute format('alter table public.%I enable row level security', u); end loop; end $$;`,
      // the list is reassigned before the loop
      `do $$ declare names text[] := array['alpha']; t text; begin names := array['zzz'];\n` +
        `foreach t in array names loop execute format('alter table public.%I enable row level security', t); end loop; end $$;`,
      // commented out
      `do $$ declare t text; begin foreach t in array array['alpha'] loop\n` +
        `-- execute format('alter table public.%I enable row level security', t);\nend loop; end $$;`,
      // a schema-qualified element would become one quoted identifier
      `do $$ declare t text; begin foreach t in array array['public.alpha'] loop\n` +
        `execute format('alter table %I enable row level security', t); end loop; end $$;`,
    ];
    for (const loop of cases) {
      expect(tablesWithoutRls({ [M1]: 'create table alpha (id int);\n' + loop }), loop).toEqual([
        `public.alpha ${M1}:1`,
      ]);
    }
  });
});

describe('SUPA-002 RLS enabled before "create table if not exists"', () => {
  const M3 = 'supabase/migrations/20240103000000_later.sql';

  it('keeps RLS enabled on a table that existed before the migrations created it', () => {
    expect(
      tablesWithoutRls({
        [M1]: 'alter table public.legacy enable row level security;',
        [M2]: 'create table if not exists public.legacy (id int);',
      }),
    ).toEqual([]);
  });

  it('uses the last RLS state before the create', () => {
    expect(
      tablesWithoutRls({
        [M1]: 'alter table legacy enable row level security;',
        [M2]: 'alter table legacy disable row level security;',
        [M3]: 'create table if not exists legacy (id int);',
      }),
    ).toEqual([`public.legacy ${M3}:1`]);
  });

  it('a plain "create table" makes a new table, without RLS', () => {
    expect(
      tablesWithoutRls({
        [M1]: 'alter table legacy enable row level security;',
        [M2]: 'create table legacy (id int);',
      }),
    ).toEqual([`public.legacy ${M2}:1`]);
  });

  it('forgets the RLS state of a table that is dropped before the create', () => {
    expect(
      tablesWithoutRls({
        [M1]: 'alter table legacy enable row level security;\ndrop table if exists legacy;',
        [M2]: 'create table if not exists legacy (id int);',
      }),
    ).toEqual([`public.legacy ${M2}:1`]);
  });

  it('does not apply the RLS state of another table', () => {
    expect(
      tablesWithoutRls({
        [M1]: 'alter table legacy enable row level security;',
        [M2]: 'create table if not exists other (id int);',
      }),
    ).toEqual([`public.other ${M2}:1`]);
  });

  it('follows a rename of a table created outside the migrations', () => {
    expect(
      tablesWithoutRls({
        [M1]: 'alter table old_name enable row level security;\nalter table old_name rename to new_name;',
        [M2]: 'create table if not exists new_name (id int);',
      }),
    ).toEqual([]);
  });
});

describe('SUPA-002 loose files and tables a migration drops', () => {
  const LOOSE = 'supabase/old_schema.sql';

  it('ignores a loose file table that a migration drops', () => {
    expect(
      tablesWithoutRls({
        [M1]: 'drop table if exists public.orphan_a, orphan_b cascade;',
        [LOOSE]: 'create table orphan_a (id int);\ncreate table orphan_b (id int);',
      }),
    ).toEqual([]);
  });

  it('still reports the other tables of the loose file', () => {
    expect(
      tablesWithoutRls({
        [M1]: 'drop table if exists orphan_a cascade;',
        [LOOSE]: 'create table orphan_a (id int);\ncreate table kept (id int);',
      }),
    ).toEqual([`public.kept ${LOOSE}:2`]);
  });

  it('a drop inside a loose file does not hide tables of other loose files', () => {
    expect(
      tablesWithoutRls({
        [M1]: 'select 1;',
        'supabase/a_cleanup.sql': 'drop table if exists scratch;',
        'supabase/b_setup.sql': 'create table scratch (id int);',
      }),
    ).toEqual(['public.scratch supabase/b_setup.sql:1']);
  });

  it('keeps reporting a table a migration drops and creates again', () => {
    expect(
      tablesWithoutRls({
        [M1]: 'drop table if exists t;\ncreate table t (id int);',
        [LOOSE]: 'create table if not exists t (id int);',
      }),
    ).toEqual([`public.t ${M1}:2`]);
  });
});

describe('SUPA-002 tables removed from a publication', () => {
  const M3 = 'supabase/migrations/20240103000000_again.sql';
  const WITH_RLS =
    'create table public.x (id int);\nalter table public.x enable row level security;';
  const AGAIN = 'create table if not exists public.x (id int);';

  it.each([
    'ALTER PUBLICATION supabase_realtime DROP TABLE public.x;',
    'alter publication "supabase_realtime"\n  drop table only public.x;',
    'do $$ begin alter publication supabase_realtime drop table public.x; end $$;',
  ])('does not take it for a dropped table: %s', (sql) => {
    expect(tablesWithoutRls({ [M1]: WITH_RLS, [M2]: sql, [M3]: AGAIN })).toEqual([]);
  });

  it('keeps reporting a table without RLS that is removed from realtime', () => {
    expect(
      tablesWithoutRls({
        [M1]: 'create table public.x (id int);',
        [M2]: 'alter publication supabase_realtime drop table public.x;',
      }),
    ).toEqual([`public.x ${M1}:1`]);
  });

  it('still follows a real drop table right after a publication change', () => {
    expect(
      tablesWithoutRls({
        [M1]: WITH_RLS,
        [M2]: 'alter publication supabase_realtime drop table public.x;\ndrop table public.x;',
        [M3]: AGAIN,
      }),
    ).toEqual([`public.x ${M3}:1`]);
  });
});

describe('SUPA-002 with an event trigger that enables RLS on new tables', () => {
  const FN = (
    body = "execute format('alter table if exists %s enable row level security', c.id);",
  ) =>
    `create or replace function rls_auto_enable() returns event_trigger language plpgsql as $$\nbegin\n${body}\nend;\n$$;\n`;
  const TRIGGER =
    "create event trigger ensure_rls on ddl_command_end when tag in ('CREATE TABLE') execute function rls_auto_enable();\n";
  // The quoting that pg_dump writes.
  const DUMPED =
    `CREATE OR REPLACE FUNCTION "public"."rls_auto_enable"() RETURNS "event_trigger"\n    LANGUAGE "plpgsql"\n` +
    `    AS $_$\nBEGIN\n  EXECUTE format('alter table if exists %s enable row level security', cmd.object_identity);\nEND;\n$_$;\n` +
    `CREATE EVENT TRIGGER "ensure_rls" ON "ddl_command_end" EXECUTE FUNCTION "public"."rls_auto_enable"();\n`;
  const TABLE = 'create table public.t (id int);';
  const run = (files: Record<string, string>) =>
    runRule(supa002, { ...BROWSER_CLIENT, ...files }).findings;
  const severities = (files: Record<string, string>) => run(files).map((f) => f.severity ?? 'high');

  it.each<[string, Record<string, string>]>([
    ['in a root export', { 'supabase_export.sql': DUMPED, [M1]: TABLE }],
    ['in any other SQL file', { 'db/security.sql': FN() + TRIGGER, [M1]: TABLE }],
    ['in a migration', { [M1]: FN() + TRIGGER, [M2]: TABLE }],
    ['with the function in another file', { [M1]: FN(), [M2]: TRIGGER + TABLE }],
    [
      'dropped and created again',
      { [M1]: `${FN()}drop event trigger if exists ensure_rls;\n${TRIGGER}${TABLE}` },
    ],
    ['and a table of a loose file', { [M1]: FN() + TRIGGER, 'supabase/setup.sql': TABLE }],
  ])('is low: trigger %s', (_, files) => {
    expect(severities(files)).toEqual(['low']);
  });

  it('does not name those tables as not verified either', () => {
    expect(runRule(supa002, { [M1]: FN() + TRIGGER, [M2]: TABLE })).toEqual({ findings: [] });
  });

  it.each<[string, Record<string, string>]>([
    ['the function does not enable RLS', { [M1]: FN('perform 1;') + TRIGGER + TABLE }],
    [
      'the function only mentions it in a comment',
      { [M1]: FN('-- enable row level security') + TRIGGER + TABLE },
    ],
    ['no trigger calls the function', { [M1]: FN() + TABLE }],
    ['the trigger is commented out', { [M1]: `${FN()}-- ${TRIGGER}${TABLE}` }],
    [
      'the trigger runs on another event',
      { [M1]: FN() + TRIGGER.replace('ddl_command_end', 'sql_drop') + TABLE },
    ],
    [
      'the trigger is dropped later',
      { [M1]: FN() + TRIGGER + TABLE, [M2]: 'drop event trigger ensure_rls;' },
    ],
    [
      'the trigger is disabled later',
      { [M1]: FN() + TRIGGER + TABLE, [M2]: 'alter event trigger ensure_rls disable;' },
    ],
    ['the trigger is in a rollback', { 'supabase/rollbacks/a.sql': FN() + TRIGGER, [M1]: TABLE }],
    [
      'RLS is disabled on the table',
      { [M1]: FN() + TRIGGER + TABLE, [M2]: 'alter table t disable row level security;' },
    ],
  ])('stays high when %s', (_, files) => {
    expect(severities(files)).toEqual(['high']);
  });

  it('explains why it is low', () => {
    const note = /public\.t: your project has a database trigger/;
    const explain = supa002.text.en.explain;
    const text = (sql: string) =>
      typeof explain === 'string' ? explain : explain(run({ [M1]: sql }));
    expect(text(FN() + TRIGGER + TABLE)).toMatch(note);
    expect(text(TABLE)).not.toMatch(/trigger/);
  });
});

describe('SUPA-002 schema dumps written by pg_dump', () => {
  const RLS = 'ALTER TABLE public.themes ENABLE ROW LEVEL SECURITY;';
  const MIGRATION = { [M1]: 'create table if not exists public.themes (id int);' };

  it.each([
    ['schema_only.sql', RLS],
    ['schema-only.sql', RLS],
    ['db.sql', `--\n-- PostgreSQL database dump\n--\n${RLS}`],
    // "supabase db dump" removes the comments.
    ['prod.sql', `SELECT pg_catalog.set_config('search_path', '', false);\n${RLS}`],
  ])('accepts the RLS that %s shows in the root folder', (dump, sql) => {
    expect(tablesWithoutRls({ ...MIGRATION, [dump]: sql })).toEqual([]);
  });

  it.each([
    ['a root SQL file that is not a dump', 'fix_rls.sql', RLS],
    ['a dump in a subfolder', 'docs/schema_only.sql', RLS],
    ['a dump of the table without RLS', 'schema_only.sql', 'CREATE TABLE public.themes (id int);'],
    ['a dump with RLS on another table', 'schema_only.sql', RLS.replace('themes', 'other')],
  ])('still reports the table with %s', (_, path, sql) => {
    expect(tablesWithoutRls({ ...MIGRATION, [path]: sql })).toEqual([`public.themes ${M1}:1`]);
  });
});

describe('SUPA-002 Drizzle migrations on the Supabase database', () => {
  const D0 = 'drizzle/0000_init.sql';
  const D1 = 'drizzle/migrations/0001_more.sql';
  const AUTH_FK = 'user_id uuid references auth.users(id)';

  it('reports a Drizzle table without RLS when the migrations use Supabase auth', () => {
    expect(
      tablesWithoutRls({
        [D0]: `create table public.notes (id int, ${AUTH_FK});`,
      }),
    ).toEqual([`public.notes ${D0}:1`]);
  });

  it('understands what Drizzle Kit writes: quoted names and statement breakpoints', () => {
    const sql =
      'CREATE TABLE "orders" (\n\t"id" uuid PRIMARY KEY,\n\t"user_id" uuid REFERENCES "auth"."users"("id")\n);\n' +
      '--> statement-breakpoint\nCREATE TABLE "items" ("id" uuid PRIMARY KEY);\n' +
      '--> statement-breakpoint\nALTER TABLE "orders" ENABLE ROW LEVEL SECURITY;';
    expect(tablesWithoutRls({ [D1]: sql })).toEqual([`public.items ${D1}:6`]);
  });

  it('does not report Drizzle tables with RLS enabled', () => {
    expect(
      tablesWithoutRls({
        [D0]: 'create table public.a (id int);\nalter table public.a enable row level security;',
      }),
    ).toEqual([]);
  });

  it('counts Drizzle migrations that create a table listed in the generated types', () => {
    expect(
      tablesWithoutRls({
        [TYPES]: generatedTypes(['posts']),
        [D0]: 'create table posts (id int);',
      }),
    ).toEqual([`public.posts ${D0}:1`]);
  });

  it('ignores Drizzle migrations with nothing that ties them to Supabase', () => {
    expect(tablesWithoutRls({ [D0]: 'create table posts (id int);' })).toEqual([]);
    expect(
      tablesWithoutRls({
        [TYPES]: generatedTypes(['profiles']),
        [D0]: 'create table posts (id int);',
      }),
    ).toEqual([]);
  });

  it('a mention of auth in a comment does not tie them to Supabase', () => {
    expect(tablesWithoutRls({ [D0]: '-- like auth.users\ncreate table posts (id int);' })).toEqual(
      [],
    );
  });

  it('accepts RLS enabled in the other history, whatever the order', () => {
    // Created in a Supabase migration, protected by Drizzle.
    expect(
      tablesWithoutRls({
        [M1]: 'create table public.a (id int);',
        [D0]: 'alter table public.a enable row level security;',
      }),
    ).toEqual([]);
    // Created by Drizzle, protected in a Supabase migration.
    expect(
      tablesWithoutRls({
        [M1]: 'alter table public.b enable row level security;',
        [D0]: `create table public.b (id int, ${AUTH_FK});`,
      }),
    ).toEqual([]);
  });

  it('Drizzle tables are no longer listed as outside the migrations', () => {
    const res = runRule(supa002, {
      ...BROWSER_CLIENT,
      [TYPES]: generatedTypes(['profiles', 'orders']),
      [M1]: 'create table profiles (id int);\nalter table profiles enable row level security;',
      [D0]: 'create table orders (id int);\nalter table orders enable row level security;',
    });
    expect(res.findings).toEqual([]);
    expect(res.coverage ?? []).toEqual([]);
  });

  it('with only Drizzle migrations there is no "no migrations" warning', () => {
    const res = runRule(supa002, {
      ...BROWSER_CLIENT,
      [D0]: 'create table a (id int);\nalter table a enable row level security;',
    });
    expect(res.coverage ?? []).toEqual([]);
  });

  it('ignores Drizzle snapshots, tests and backups', () => {
    for (const path of ['drizzle/tests/0000.sql', 'drizzle_backup/0000.sql']) {
      expect(tablesWithoutRls({ [path]: `create table t (id int, ${AUTH_FK});` })).toEqual([]);
    }
  });
});
