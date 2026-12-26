import { excerpt } from '../../mask.js';
import { NOT_IN_GIT, type Finding, type Lang, type Rule, type SourceFile } from '../../types.js';
import { gitDetail, notInGitNote, withEnvGitNote } from '../shared/env-files.js';
import { at, bullets, detail as d } from '../shared/prompt.js';
import { isTestOrDoc, withExampleNote } from '../shared/test-or-doc.js';

const ID = 'SECRET-004';

/** -----BEGIN PRIVATE KEY-----, RSA/EC/DSA/OPENSSH/ENCRYPTED ... PRIVATE KEY, PGP PRIVATE KEY BLOCK. */
const BEGIN = /-----BEGIN ((?:[A-Z0-9]+ )*)PRIVATE KEY(?: BLOCK)?-----/g;
const END = /-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----/;
/** An armor header such as "Proc-Type: 4,ENCRYPTED" or "Version: GnuPG v2". */
const ARMOR_HEADER = /^[A-Za-z][A-Za-z-]*:\s/;
const BASE64_LINE = /^[A-Za-z0-9+/]+={0,2}$/;
/** The smallest real key (Ed25519, PKCS#8) has a 64-character body. */
const MIN_BODY = 64;
const MAX_SEGMENTS = 200;

/**
 * Key of a local development certificate, as created by mkcert: localhost-key.pem,
 * localhost+2-key.pem, myapp.local-key.pem. It only protects connections to your own machine.
 */
const LOCAL_CERT_KEY = /(?:^|\/)(?:localhost(?:\+\d+)?|[^/]+\.local)-key\.pem$/i;

const LOCKFILE =
  /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lock)$/;

/** Removes quotes, string concatenation and trailing commas around one line of the key. */
const clean = (s: string) =>
  s
    .trim()
    .replace(/^[\s"'`+(]+/, '')
    .replace(/[\s"'`+,;)\\]+$/, '');

/**
 * Length of the base64 body that follows a BEGIN marker, in a .pem file, in a template string or
 * in a JSON value with "\n" escapes. It stops at the END marker or at the first line that is not
 * part of a key, so code that only mentions the marker (pem.startsWith('-----BEGIN ...')),
 * templates (${key}) and placeholders (MIIE..., YOUR_KEY_HERE) are not keys.
 */
function bodyLength(lines: string[], lineIndex: number, after: number): number {
  const segments = [
    ...lines[lineIndex]!.slice(after).split('\\n'),
    ...lines.slice(lineIndex + 1, lineIndex + MAX_SEGMENTS).flatMap((l) => l.split('\\n')),
  ];
  let length = 0;
  for (const raw of segments.slice(0, MAX_SEGMENTS)) {
    const s = clean(raw);
    if (END.test(s)) break;
    if (s === '' || ARMOR_HEADER.test(s)) continue;
    if (!BASE64_LINE.test(s)) {
      // "MIIEv...KEY-----" ends the body on the same line as its END marker.
      const beforeEnd = s.split(/-----END/)[0]!;
      if (s.includes('-----END') && BASE64_LINE.test(clean(beforeEnd))) {
        length += clean(beforeEnd).length;
      }
      break;
    }
    length += s.length;
  }
  return length;
}

const KNOWN_TYPE = /^(?:RSA|EC|DSA|OPENSSH|ENCRYPTED|PGP|SSH2 ENCRYPTED|ED25519|X25519)$/;
/** RSA, EC, OPENSSH, ENCRYPTED, PGP... or PKCS#8 for a plain "PRIVATE KEY". */
const typeOf = (prefix: string) => {
  const type = prefix.trim();
  return type === '' ? 'PKCS#8' : KNOWN_TYPE.test(type) ? type : 'other';
};

function check(file: SourceFile): Finding[] {
  const findings: Finding[] = [];
  const example = isTestOrDoc(file.path);
  const localCert = LOCAL_CERT_KEY.test(file.path);
  file.lines.forEach((line, i) => {
    for (const m of line.matchAll(BEGIN)) {
      const start = m.index ?? 0;
      const end = start + m[0].length;
      if (bodyLength(file.lines, i, end) < MIN_BODY) continue;
      const rest = line.slice(end).trim();
      const type = typeOf(m[1] ?? '');
      const marker = type === 'other' ? '-----BEGIN … PRIVATE KEY-----' : m[0];
      findings.push({
        ruleId: ID,
        file: file.path,
        line: i + 1,
        column: start + 1,
        ...(localCert ? { severity: 'low' as const } : example && { severity: 'medium' as const }),
        // Only the marker: no part of the key body is ever shown.
        evidence: excerpt(line, start, line.length, marker + (rest ? '****…' : '')),
        details: {
          type,
          ...(localCert && { localCert: 'true' }),
          ...gitDetail(file),
        },
      });
    }
  });
  return findings;
}

// ------------------------------------------------------------------ texts

const T = {
  en: {
    explain:
      'A private key (-----BEGIN … PRIVATE KEY-----) is stored in a file of your repository. A ' +
      'private key proves identity: whoever has a copy can sign login tokens as your app, connect ' +
      'to your servers, decrypt your data or act as your service account (for example a Firebase ' +
      'or Google Cloud service account, whose JSON file contains a private key). Anyone who can ' +
      'see the repository can copy it, and deleting the file does not remove it from the git history.',
    fix: [
      'Treat the key as compromised and replace it where it was created: for a Google Cloud or ' +
        'Firebase service account, delete the key in IAM → Service accounts → Keys and create a new ' +
        'one; for an SSH or deploy key, remove it from the server (authorized_keys) or the GitHub ' +
        'settings and generate a new pair; for a key that signs tokens (JWT), generate a new pair ' +
        'and switch to it.',
      'Delete the file from the repository (git rm --cached) and add it to .gitignore (*.pem, ' +
        '*.key, service account .json files).',
      "Give the new key to the app as a secret: an environment variable or your hosting's " +
        'secret manager, never a file in the code.',
    ],
    prompt: (list: string) =>
      `My repository contains private keys:\n${list}\n` +
      'Before changing any code, remind me to replace each key where it was created (Google ' +
      'Cloud/Firebase: IAM → Service accounts → Keys; SSH or deploy keys: the server or GitHub ' +
      'settings; JWT signing keys: a new key pair), because anyone who saw the repository may ' +
      'have a copy and it stays in the git history.\n' +
      'Then:\n' +
      '1. Remove the key files from git (git rm --cached) and add them to .gitignore.\n' +
      '2. Change the code to load the key from an environment variable or a secret manager, and ' +
      'stop with a clear error if it is missing.\n' +
      '3. Tell me how to set that secret in my hosting without writing its value.\n' +
      'Do not write any real or made-up key in the code.',
  },
};

const LOCAL_CERT_NOTE: Record<Lang, string> = {
  en:
    'this is the key of a local development certificate (for example made with mkcert): it only ' +
    'protects connections to your own machine, so the risk is low. Keep it out of git anyway, and ' +
    'never use it for a real domain.',
};

function explain(fs: Finding[], lang: Lang): string {
  const local = [...new Set(fs.filter((f) => d(f, 'localCert') === 'true').map((f) => f.file))];
  const base =
    local.length > 0
      ? `${T[lang].explain}\n${local.join(', ')}: ${LOCAL_CERT_NOTE[lang]}`
      : T[lang].explain;
  return withEnvGitNote(withExampleNote(base, fs, lang), fs, lang, 'key');
}

const list = (fs: Finding[]) => bullets(fs.map((f) => `${at(f)} (type ${d(f, 'type')})`));

export const secret004: Rule = {
  id: ID,
  severity: 'critical', // tests, fixtures and docs: medium; local certificate keys: low
  category: 'secrets',
  appliesTo: (file) => !LOCKFILE.test(file.path),
  // Only files in the repository: a key file that git does not track is not exposed by it.
  // The next commit could publish it, though.
  check: ({ files }) => ({
    findings: files.filter((f) => f.tracked !== false).flatMap(check),
    coverage: notInGitNote(ID, files.filter((f) => f.tracked === false).flatMap(check)),
  }),
  coverageText: {
    en: {
      [NOT_IN_GIT]: (note) =>
        'A private key is in files that git does not have yet, so it has not reached the ' +
        'repository, but your next commit could publish it. Add them to .gitignore: ' +
        `${note.details?.files}`,
    },
  },
  text: {
    en: {
      title: 'Private key stored in the repository',
      explain: (fs) => explain(fs, 'en'),
      fix: () => T.en.fix.map((s, i) => `${i + 1}. ${s}`).join(' '),
      fixPrompt: (fs) => T.en.prompt(list(fs)),
    },
  },
};
