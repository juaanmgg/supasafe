import { describe, expect, it } from 'vitest';
import { VERDICTS, rlsCheckSql } from '../../src/rules/supabase/rls-check-sql.js';

describe('rlsCheckSql', () => {
  it.each(['en', 'es'] as const)('is a single read-only query (%s)', (lang) => {
    const sql = rlsCheckSql(lang);
    // Comment lines aside, nothing that writes or changes the database.
    const code = sql
      .split('\n')
      .filter((l) => !l.startsWith('--'))
      .join('\n');
    expect(code).toMatch(/^select /);
    expect(code).not.toMatch(
      /\b(?:insert|update|delete|alter|drop|create|grant|revoke|truncate)\b/i,
    );
    expect(code.match(/;/g)).toHaveLength(1);
    expect(code.trimEnd().endsWith(';')).toBe(true);
  });

  it.each(['en', 'es'] as const)(
    'reads RLS and policies of the public schema only (%s)',
    (lang) => {
      const sql = rlsCheckSql(lang);
      expect(sql).toContain('c.relrowsecurity');
      expect(sql).toContain('pg_policies');
      expect(sql).toContain("n.nspname = 'public'");
    },
  );

  it.each(['en', 'es'] as const)('explains every row in plain words (%s)', (lang) => {
    const sql = rlsCheckSql(lang);
    for (const verdict of Object.values(VERDICTS[lang])) {
      // A quote would end the SQL string early.
      expect(verdict).not.toContain("'");
      expect(sql).toContain(`'${verdict}'`);
    }
    expect(sql.split('\n')[0]).toMatch(
      lang === 'en' ? /^-- Supabase dashboard > SQL Editor/ : /^-- Panel de Supabase > SQL Editor/,
    );
  });
});
