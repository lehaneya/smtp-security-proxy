import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { ATTACHMENT_TYPES, isEntityName, isMimeType } from './catalogs';
import { durationSeconds, secondsDuration } from './fields';

describe('catalogs', () => {
  it('marks exactly the scanner built-in blocked attachment types', () => {
    const java = readFileSync(
      // Tests run from portal/ (vitest's root).
      resolve(process.cwd(), '../scan-pipeline/src/main/java/com/smtpproxy/scan/TikaScanEngine.java'),
      'utf8',
    );
    const block = /DEFAULT_BLOCKED_MIME_TYPES = Set\.of\(([\s\S]*?)\);/.exec(java)?.[1];
    expect(block).toBeDefined();
    const fromJava = [...block!.matchAll(/"([^"]+)"/g)].map((m) => m[1]).sort();
    const builtIn = ATTACHMENT_TYPES.filter((e) => e.builtIn).map((e) => e.value).sort();
    expect(builtIn).toEqual(fromJava);
  });

  it('has no duplicate values', () => {
    const values = ATTACHMENT_TYPES.map((e) => e.value);
    expect(new Set(values).size).toBe(values.length);
  });

  it('validates custom values', () => {
    expect(isMimeType('application/x-foo')).toBeUndefined();
    expect(isMimeType('exe')).toBeDefined();
    expect(isEntityName('MY_ID_2')).toBeUndefined();
    expect(isEntityName('my id')).toBeDefined();
  });
});

describe('durations', () => {
  it('reads ISO-8601 time durations as seconds', () => {
    expect(durationSeconds('PT10S')).toBe(10);
    expect(durationSeconds('PT1M30S')).toBe(90);
    expect(durationSeconds('PT1H')).toBe(3600);
    expect(durationSeconds('PT0.5S')).toBe(0.5);
    expect(durationSeconds('PT')).toBeUndefined();
    expect(durationSeconds('P1D')).toBeUndefined();
    expect(durationSeconds('10s')).toBeUndefined();
  });

  it('writes seconds back as ISO-8601', () => {
    expect(secondsDuration(90)).toBe('PT90S');
    expect(secondsDuration(0.5)).toBe('PT0.5S');
  });
});
