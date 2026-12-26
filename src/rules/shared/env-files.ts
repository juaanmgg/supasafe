import {
  NOT_IN_GIT,
  type CoverageNote,
  type Finding,
  type Lang,
  type SourceFile,
} from '../../types.js';
import { detail as d } from './prompt.js';

/** .env, .env.production, ".env copy"... */
export const isEnvFile = (path: string): boolean => /^\.env\b/.test(path.split('/').pop() ?? '');

/**
 * { git: 'tracked' } for a .env file that git tracks, { git: 'untracked' } for one that git does
 * not track (and .gitignore does not exclude), {} for other files or when git is not available.
 */
export function gitDetail(file: SourceFile): { git?: 'tracked' | 'untracked' } {
  if (!isEnvFile(file.path) || file.tracked === undefined) return {};
  return { git: file.tracked ? 'tracked' : 'untracked' };
}

/**
 * A warning for secrets in files that git does not track and .gitignore does not exclude: they are
 * not in the repository, so they are not findings, but the next commit could publish them.
 */
export function notInGitNote(ruleId: string, findings: Finding[]): CoverageNote[] {
  // Examples and secrets of this computer only (a lower severity) are not worth a warning.
  const files = [...new Set(findings.filter((f) => !f.severity).map((f) => f.file))];
  return files.length > 0
    ? [{ ruleId, key: NOT_IN_GIT, details: { files: files.join(', ') } }]
    : [];
}

type Noun = 'key' | 'secret';

const TRACKED: Record<Lang, Record<Noun, string>> = {
  en: {
    key:
      'this .env file is versioned in git, so the key is already exposed in the repository (and ' +
      'its history) to anyone who can see it. Rotating it is mandatory: deleting the file or the ' +
      'line does not undo the leak.',
    secret:
      'this .env file is versioned in git, so the secret is already exposed in the repository (and ' +
      'its history) to anyone who can see it. Rotating it is mandatory: deleting the file or the ' +
      'line does not undo the leak.',
  },
};

const UNTRACKED: Record<Lang, Record<Noun, string>> = {
  en: {
    key:
      'this .env file only exists on your computer (it is not in git), so the key has not reached ' +
      'the repository. But it is not in .gitignore either, so your next commit could publish it: ' +
      'add it to .gitignore now.',
    secret:
      'this .env file only exists on your computer (it is not in git), so the secret has not ' +
      'reached the repository. But it is not in .gitignore either, so your next commit could ' +
      'publish it: add it to .gitignore now.',
  },
};

const filesWith = (fs: Finding[], git: string) => [
  ...new Set(fs.filter((f) => d(f, 'git') === git).map((f) => f.file)),
];

/** Appends whether each .env file with findings is versioned in git or only exists locally. */
export function withEnvGitNote(explain: string, fs: Finding[], lang: Lang, noun: Noun): string {
  const notes = [explain];
  const tracked = filesWith(fs, 'tracked');
  const untracked = filesWith(fs, 'untracked');
  if (tracked.length > 0) notes.push(`${tracked.join(', ')}: ${TRACKED[lang][noun]}`);
  if (untracked.length > 0) notes.push(`${untracked.join(', ')}: ${UNTRACKED[lang][noun]}`);
  return notes.join('\n');
}
