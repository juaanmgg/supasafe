import type { Lang } from '../../types.js';

/** What each row of the check means, in plain words. Never contains a single quote. */
export const VERDICTS: Record<Lang, Record<'off' | 'open' | 'none' | 'ok', string>> = {
  en: {
    off: 'RLS OFF: anyone with your public key can read and change all rows. Fix this first',
    open: 'RLS on, but a policy lets everyone in (true): check this data should be public',
    none: 'RLS on, no policies: safe, but your website cannot use this table',
    ok: 'OK: RLS on, with policies',
  },
};

const HOW: Record<Lang, string[]> = {
  en: [
    '-- Supabase dashboard > SQL Editor > New query: paste this and click Run. It only reads, it changes nothing.',
    '-- If a table says RLS OFF, ask your AI tool for a new migration that enables RLS on it',
    '-- and adds policies so each user can only see and change their own rows.',
  ],
};

/**
 * Read-only query for the Supabase SQL editor that lists every table of the public schema with
 * whether RLS is on, how many policies it has and what that means. Problems come first.
 * It lists every table, not only the ones the rule could not verify, so the names found in the
 * code never end up inside the SQL.
 */
export function rlsCheckSql(lang: Lang): string {
  const v = VERDICTS[lang];
  return [
    ...HOW[lang],
    'select table_name, rls_enabled, policies,',
    '  case priority',
    `    when 1 then '${v.off}'`,
    `    when 2 then '${v.open}'`,
    `    when 3 then '${v.none}'`,
    `    else '${v.ok}' end as verdict`,
    'from (',
    '  select c.relname as table_name, c.relrowsecurity as rls_enabled,',
    '    count(p.policyname) as policies,',
    '    case when not c.relrowsecurity then 1',
    "      when bool_or(p.qual = 'true' or p.with_check = 'true') then 2",
    '      when count(p.policyname) = 0 then 3 else 4 end as priority',
    '  from pg_class c',
    '  join pg_namespace n on n.oid = c.relnamespace',
    '  left join pg_policies p on p.schemaname = n.nspname and p.tablename = c.relname',
    "  where n.nspname = 'public' and c.relkind in ('r', 'p')",
    '  group by c.relname, c.relrowsecurity',
    ') t',
    'order by priority, table_name;',
  ].join('\n');
}
