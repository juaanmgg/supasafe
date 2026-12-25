import { describe, expect, it } from 'vitest';
import { excerpt, looksLikeName, maskSecret } from '../src/mask.js';
import { realisticValue } from './helpers/realistic.js';

const ANTHROPIC = 'sk-ant-api03-FAKE-TEST-0000000000000000000000000000000000000a1b2';

describe('maskSecret', () => {
  it('keeps a recognizable prefix and the last 4 chars', () => {
    expect(maskSecret(ANTHROPIC)).toBe('sk-ant-****…a1b2');
  });

  it('never reveals more than 40% of the secret', () => {
    for (const s of [ANTHROPIC, 'AKIAFAKETEST00000000', 'abcdefghijkl', 'sk_live_FAKE0000000']) {
      const visible = maskSecret(s).replace('****…', '').length;
      expect(visible).toBeLessThanOrEqual(Math.floor(s.length * 0.4));
      expect(maskSecret(s)).not.toContain(s);
    }
  });

  it('fully hides very short values', () => {
    expect(maskSecret('abc123')).toBe('****');
  });
});

/** The excerpt of `line` around `value`, masked as the rules do. */
function show(line: string, value = ANTHROPIC): string {
  const start = line.indexOf(value);
  return excerpt(line, start, start + value.length, maskSecret(value));
}

describe('excerpt', () => {
  it('keeps the name the value is assigned to', () => {
    const lines: [string, string][] = [
      [`  const apiKey = "${ANTHROPIC}";`, 'const apiKey = "sk-ant-****…a1b2";'],
      [`API_KEY=${ANTHROPIC}`, 'API_KEY=sk-ant-****…a1b2'],
      [`{ "api_key": "${ANTHROPIC}" }`, '{ "api_key": "sk-ant-****…a1b2" }'],
      [`x(process.env.KEY || '${ANTHROPIC}')`, "… process.env.KEY || 'sk-ant-****…a1b2')"],
      [`KEY=\${KEY:-${ANTHROPIC}}`, '… KEY:-sk-ant-****…a1b2}'],
    ];
    for (const [line, expected] of lines) expect(show(line)).toBe(expected);
  });

  it('hides everything else on the line, the same secret repeated included', () => {
    expect(show(`const key = "${ANTHROPIC}"; // ${ANTHROPIC}`)).toBe(
      'const key = "sk-ant-****…a1b2"; …',
    );
    expect(show(`login("admin", "hunter2", "${ANTHROPIC}", "hunter3")`)).toBe(
      '… "sk-ant-****…a1b2", "…',
    );
  });

  it('does not take another value for a name', () => {
    expect(show(`prod ? "hunter" : "${ANTHROPIC}"`)).toBe('… "sk-ant-****…a1b2"');
    expect(show(`{ "hunter2": "${ANTHROPIC}" }`)).toBe('… "sk-ant-****…a1b2" }');
    expect(show(`curl -u hunter:${ANTHROPIC} x`)).toBe('… sk-ant-****…a1b2 …');
    expect(show(`{ tok9f8a7b: "${ANTHROPIC}" }`)).toBe('… "sk-ant-****…a1b2" }');
    // Far from the start of the line, the text is cut: what is left of a word is not a name.
    expect(show(`${'x'.repeat(200)}: "${ANTHROPIC}"`)).toBe('… "sk-ant-****…a1b2"');
  });

  it('shortens very long excerpts', () => {
    expect(excerpt('x'.repeat(500), 0, 500, 'x'.repeat(500)).length).toBeLessThanOrEqual(120);
  });
});

describe('looksLikeName', () => {
  it.each([
    'JWT_SECRET',
    'JWT_SECRET_2024_01',
    'x-api-key',
    'X-Api-Key',
    'accessTokenSecret',
    'apiKey2',
    'spring.jwt.secret',
  ])('accepts %s', (name) => expect(looksLikeName(name)).toBe(true));
  it.each([
    realisticValue(24),
    `${realisticValue(24)}JWT_SECRET`,
    `jwt_secret_${realisticValue(20)}`,
    'x'.repeat(41),
    'Sunflower42GardenJWT_SECRET',
    'Sunflower42GardenapiKey',
    'sunflowerX-Api-Key',
  ])('rejects a random value, alone or glued to a name (%#)', (word) =>
    expect(looksLikeName(word)).toBe(false),
  );
});
