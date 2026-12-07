export const en = {
  scanned: (files: number, path: string) => `${files} files scanned in ${path}`,
  skipped: (n: number) => `${n} skipped (binary or larger than 1 MB)`,
  score: 'Score',
  severity: { critical: 'critical', high: 'high', medium: 'medium', low: 'low' },
  severityCount: (n: number, s: 'critical' | 'high' | 'medium' | 'low') => `${n} ${s}`,
  notVerified: 'Not verified',
  checkIt: 'Check it yourself (copy and run this, it changes nothing):',
  noFindings: 'No problems found by the checks that ran.',
  whatsWrong: "What's wrong",
  howToFix: 'How to fix it',
  fixPrompt: 'Prompt to fix it (paste it into Claude, Lovable, Cursor…)',
  locations: (n: number) => (n === 1 ? '1 place' : `${n} places`),
  footerBlocking: 'Fix the critical and high issues first. Your code never left this computer.',
  footerOk: 'Your code never left this computer.',
};

export type Messages = typeof en;
