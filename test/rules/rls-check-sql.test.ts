import { describe, expect, it } from 'vitest';
import { VERDICTS, rlsCheckSql } from '../../src/rules/supabase/rls-check-sql.js';

describe('rlsCheckSql', () => {
  it('is a single read-only query', () => {
    const sql = rlsCheckSql('en');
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

  it('reads RLS and policies of the public schema only', () => {
    const sql = rlsCheckSql('en');
    expect(sql).toContain('c.relrowsecurity');
    expect(sql).toContain('pg_policies');
    expect(sql).toContain("n.nspname = 'public'");
  });

  it('explains every row in plain words', () => {
    const sql = rlsCheckSql('en');
    for (const verdict of Object.values(VERDICTS.en)) {
      // A quote would end the SQL string early.
      expect(verdict).not.toContain("'");
      expect(sql).toContain(`'${verdict}'`);
    }
    expect(sql.split('\n')[0]).toMatch(/^-- Supabase dashboard > SQL Editor/);
  });
});
