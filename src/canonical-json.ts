/**
 * RFC 8785 JSON Canonicalization Scheme (JCS), strict I-JSON input.
 *
 * Witnium's pack builder and identity attestations canonicalize with
 * byte-identical copies of this file, and every copy is tested against the
 * same shared vectors (here tests/fixtures/jcs-vectors.json).
 *
 * Why local rather than a dependency: JCS is small, entirely deterministic
 * and on the signing path. Owning it means the rules cannot drift behind an
 * upstream patch, and the verifier keeps zero Witnium-owned dependencies.
 *
 * Output rules (RFC 8785):
 *  - UTF-8, no insignificant whitespace.
 *  - Object members sorted by UTF-16 code units of the key (RFC 8785
 *    §3.2.3); this is JavaScript's default string comparison.
 *  - Strings escape only what RFC 8259 requires: `"`, `\`, and U+0000 to
 *    U+001F, using the short forms \b \t \n \f \r where they exist and
 *    lowercase \u00xx otherwise.
 *  - Numbers use ECMAScript Number::toString (JSON.stringify), and -0 is
 *    written as 0.
 *  - Arrays keep their order.
 *
 * Input rules (I-JSON, RFC 7493). Anything outside JSON's data model is
 * rejected with a CanonicalizationError, never dropped or coerced:
 *  - strings and object keys must be well-formed UTF-16 (no lone
 *    surrogates); otherwise UTF-8 encoding would replace them with U+FFFD
 *    and distinct inputs would produce the same signed bytes
 *  - `undefined`, anywhere: as the value, an object member or an array
 *    element (JSON.stringify would silently drop or null it)
 *  - NaN and ±Infinity
 *  - functions, symbols and bigint (callers convert bigint to a string or a
 *    safe number themselves)
 *  - objects that are not plain (Date, Map, Set, Buffer, typed arrays, class
 *    instances), arrays that are not plain (subclasses, holes, extra
 *    non-index properties), and symbol-keyed properties on either; toJSON is
 *    never called
 *  - cycles (an object or array that contains itself); repeated acyclic
 *    references are fine and serialize once per occurrence
 *
 * Duplicate keys are out of scope: inputs are JavaScript values, which
 * cannot hold duplicate keys.
 */

export type CanonicalizationErrorCode =
  | 'lone_surrogate'
  | 'undefined'
  | 'non_finite_number'
  | 'unsupported_type'
  | 'non_plain_object'
  | 'symbol_key'
  | 'sparse_array'
  | 'cycle';

export class CanonicalizationError extends Error {
  readonly code: CanonicalizationErrorCode;
  /** JSON Pointer (RFC 6901) to the offending value; '' is the root. */
  readonly path: string;

  constructor(code: CanonicalizationErrorCode, path: string, reason: string) {
    super(`canonicalize: ${reason} at ${path === '' ? '(root)' : path}`);
    this.name = 'CanonicalizationError';
    this.code = code;
    this.path = path;
  }
}

export function canonicalize(value: unknown): string {
  return serializeValue(value, '', new Set());
}

export function canonicalizeToBytes(value: unknown): Uint8Array {
  return new TextEncoder().encode(canonicalize(value));
}

/**
 * `ancestors` holds the objects and arrays currently being serialized on the
 * path from the root, to detect cycles.
 */
function serializeValue(
  value: unknown,
  path: string,
  ancestors: Set<object>,
): string {
  if (value === null) return 'null';
  switch (typeof value) {
    case 'boolean':
      return value ? 'true' : 'false';
    case 'number':
      return serializeNumber(value, path);
    case 'string':
      return serializeString(value, path);
    case 'object': {
      if (ancestors.has(value)) {
        throw new CanonicalizationError(
          'cycle',
          path,
          'cannot serialize a cyclic structure',
        );
      }
      ancestors.add(value);
      const out = Array.isArray(value)
        ? serializeArray(value, path, ancestors)
        : serializeObject(value, path, ancestors);
      ancestors.delete(value);
      return out;
    }
    case 'undefined':
      throw new CanonicalizationError(
        'undefined',
        path,
        'cannot serialize value of type undefined',
      );
    default:
      throw new CanonicalizationError(
        'unsupported_type',
        path,
        `cannot serialize value of type ${typeof value}`,
      );
  }
}

function serializeNumber(n: number, path: string): string {
  if (!Number.isFinite(n)) {
    throw new CanonicalizationError(
      'non_finite_number',
      path,
      `non-finite number ${n}`,
    );
  }
  if (Object.is(n, -0)) return '0';
  return JSON.stringify(n);
}

function serializeString(s: string, path: string): string {
  let out = '"';
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code === 0x22) {
      out += '\\"';
    } else if (code === 0x5c) {
      out += '\\\\';
    } else if (code === 0x08) {
      out += '\\b';
    } else if (code === 0x09) {
      out += '\\t';
    } else if (code === 0x0a) {
      out += '\\n';
    } else if (code === 0x0c) {
      out += '\\f';
    } else if (code === 0x0d) {
      out += '\\r';
    } else if (code < 0x20) {
      out += '\\u' + code.toString(16).padStart(4, '0');
    } else if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < s.length ? s.charCodeAt(i + 1) : -1;
      if (next < 0xdc00 || next > 0xdfff) {
        throw new CanonicalizationError(
          'lone_surrogate',
          path,
          `lone high surrogate U+${code.toString(16)} at string index ${i}`,
        );
      }
      out += s[i] + s[i + 1];
      i++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      throw new CanonicalizationError(
        'lone_surrogate',
        path,
        `lone low surrogate U+${code.toString(16)} at string index ${i}`,
      );
    } else {
      out += s[i];
    }
  }
  out += '"';
  return out;
}

function serializeArray(
  arr: readonly unknown[],
  path: string,
  ancestors: Set<object>,
): string {
  assertPlain(arr, Array.prototype, path);
  for (let i = 0; i < arr.length; i++) {
    if (!(i in arr)) {
      throw new CanonicalizationError(
        'sparse_array',
        `${path}/${i}`,
        'sparse array hole',
      );
    }
  }
  if (Object.keys(arr).length !== arr.length) {
    throw new CanonicalizationError(
      'non_plain_object',
      path,
      'cannot serialize an array with non-index properties',
    );
  }
  const parts: string[] = [];
  for (let i = 0; i < arr.length; i++) {
    parts.push(serializeValue(arr[i], `${path}/${i}`, ancestors));
  }
  return '[' + parts.join(',') + ']';
}

function serializeObject(
  obj: object,
  path: string,
  ancestors: Set<object>,
): string {
  assertPlain(obj, Object.prototype, path);
  const record = obj as Record<string, unknown>;
  // Default string comparison is UTF-16 code-unit order, as RFC 8785 requires.
  const keys = Object.keys(record).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const members: string[] = [];
  for (const key of keys) {
    const memberPath = `${path}/${escapePointerToken(key)}`;
    members.push(
      `${serializeString(key, memberPath)}:${serializeValue(record[key], memberPath, ancestors)}`,
    );
  }
  return '{' + members.join(',') + '}';
}

/**
 * Plain means: the expected prototype (or, for objects, a null prototype)
 * and no symbol-keyed properties.
 */
function assertPlain(value: object, expectedProto: object, path: string): void {
  const proto: unknown = Object.getPrototypeOf(value);
  const plain =
    proto === expectedProto ||
    (expectedProto === Object.prototype && proto === null);
  if (!plain) {
    const ctor = (value as { constructor?: { name?: unknown } }).constructor;
    const name = typeof ctor?.name === 'string' ? ctor.name : 'unknown';
    throw new CanonicalizationError(
      'non_plain_object',
      path,
      `cannot serialize non-plain ${Array.isArray(value) ? 'array' : 'object'} (${name})`,
    );
  }
  if (Object.getOwnPropertySymbols(value).length > 0) {
    throw new CanonicalizationError(
      'symbol_key',
      path,
      'cannot serialize symbol keys',
    );
  }
}

function escapePointerToken(key: string): string {
  return key.replace(/~/g, '~0').replace(/\//g, '~1');
}
