/**
 * Shared RFC 8785 / I-JSON vectors against the verifier's own canonicalizer.
 * tests/fixtures/jcs-vectors.json is byte-identical to the vector file
 * Witnium's other canonicalizer copies are tested against.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'fs';
import { fileURLToPath } from 'url';
import { canonicalize, canonicalizeToBytes, CanonicalizationError } from '../src/canonical-json';

interface VectorFile {
  version: number;
  valid: Array<{ name: string; input: string; expected: string }>;
  invalid: Array<{ name: string; input: string; code: string; path: string }>;
}

const vectors = JSON.parse(
  readFileSync(fileURLToPath(new URL('./fixtures/jcs-vectors.json', import.meta.url)), 'utf8'),
) as VectorFile;

function isSpecial(node: unknown): node is { $special: string } {
  return (
    node !== null &&
    typeof node === 'object' &&
    !Array.isArray(node) &&
    Object.keys(node).length === 1 &&
    typeof (node as { $special?: unknown }).$special === 'string'
  );
}

function special(tag: string): unknown {
  switch (tag) {
    case 'undefined':
      return undefined;
    case 'NaN':
      return NaN;
    case 'Infinity':
      return Infinity;
    case '-Infinity':
      return -Infinity;
    case 'bigint':
      return BigInt(1);
    case 'function':
      return () => 1;
    case 'symbol':
      return Symbol('s');
    case 'date':
      return new Date(0);
    case 'map':
      return new Map([['a', 1]]);
    case 'bytes':
      return new Uint8Array([1, 2]);
    case 'symbol-key':
      return { a: 1, [Symbol('k')]: 2 };
    case 'array-subclass': {
      class Tuple extends Array<number> {}
      return Tuple.from([1, 2]);
    }
    case 'array-extra-prop':
      return Object.assign([1], { extra: undefined });
    case 'array-symbol-key':
      return Object.assign([1], { [Symbol('k')]: 2 });
    case 'cycle-object': {
      const o: Record<string, unknown> = { a: 1 };
      o.self = o;
      return o;
    }
    case 'cycle-array': {
      const a: unknown[] = [1];
      a.push(a);
      return a;
    }
    default:
      throw new Error(`unknown $special tag ${tag}`);
  }
}

function decode(node: unknown): unknown {
  if (Array.isArray(node)) {
    const out: unknown[] = new Array(node.length);
    node.forEach((item, i) => {
      if (isSpecial(item) && item.$special === 'hole') return;
      out[i] = decode(item);
    });
    return out;
  }
  if (node !== null && typeof node === 'object') {
    if (isSpecial(node)) return special(node.$special);
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(node)) out[k] = decode(v);
    return out;
  }
  return node;
}

describe('shared JCS vectors: verifier package canonicalizer', () => {
  it('loads a non-trivial vector file', () => {
    expect(vectors.version).toBe(1);
    expect(vectors.valid.length).toBeGreaterThan(50);
    expect(vectors.invalid.length).toBeGreaterThan(20);
  });

  for (const v of vectors.valid) {
    it(`valid: ${v.name}`, () => {
      const value = decode(JSON.parse(v.input));
      expect(canonicalize(value)).toBe(v.expected);
      expect(Buffer.from(canonicalizeToBytes(value))).toEqual(Buffer.from(v.expected, 'utf8'));
    });
  }

  for (const v of vectors.invalid) {
    it(`invalid: ${v.name} -> ${v.code} at "${v.path}"`, () => {
      const value = decode(JSON.parse(v.input));
      let caught: unknown;
      try {
        canonicalize(value);
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(CanonicalizationError);
      expect((caught as CanonicalizationError).code).toBe(v.code);
      expect((caught as CanonicalizationError).path).toBe(v.path);
    });
  }
});
