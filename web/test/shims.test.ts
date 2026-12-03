import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { createHash as browserHash } from '../src/shims/crypto.js';
import { ed25519Verify as browserVerify } from '../src/shims/ed25519.js';
import { ed25519 } from '@noble/curves/ed25519';
import { sha512 } from '@noble/hashes/sha512';

// The Node implementation the page replaces: the repository root's dist/ed25519.js,
// built from the same commit (npm ci && npm run build at the root first).
const { ed25519Verify: nodeVerify } = createRequire(import.meta.url)(
  fileURLToPath(new URL('../../dist/ed25519.js', import.meta.url)),
) as {
  ed25519Verify: (m: Uint8Array, sig: string, pub: string) => boolean;
};

const L = (1n << 252n) + 27742317777372353535851937790883648493n;
const le = (n: bigint) =>
  Buffer.from(n.toString(16).padStart(64, '0'), 'hex').reverse();

describe('the browser shims answer as the Node code they replace', () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const pub = publicKey
    .export({ format: 'der', type: 'spki' })
    .subarray(12)
    .toString('hex');
  const message = new TextEncoder().encode('witnium chain: a witness payload');
  const sig = sign(null, message, privateKey).toString('hex');
  const other = generateKeyPairSync('ed25519')
    .publicKey.export({ format: 'der', type: 'spki' })
    .subarray(12)
    .toString('hex');
  // The same signature with S + L: valid under ZIP-215, refused by RFC 8032 and OpenSSL.
  const s = BigInt(
    '0x' + Buffer.from(sig.slice(64), 'hex').reverse().toString('hex'),
  );
  const malleated = sig.slice(0, 64) + le(s + L).toString('hex');
  const flipped = (sig[0] === '0' ? '1' : '0') + sig.slice(1);

  it.each([
    ['a valid signature', message, sig, pub],
    ['a valid signature, 0x-prefixed', message, '0x' + sig, '0x' + pub],
    ['another message', new TextEncoder().encode('something else'), sig, pub],
    ['another key', message, sig, other],
    ['a flipped bit', message, flipped, pub],
    ['a non-canonical S', message, malleated, pub],
    ['a short signature', message, sig.slice(2), pub],
    ['a short key', message, sig, pub.slice(2)],
    ['non-hex', message, 'zz' + sig.slice(2), pub],
  ])('%s', (_why, m, signature, key) => {
    expect(browserVerify(m, signature, key)).toBe(
      nodeVerify(m, signature, key),
    );
  });

  it('refuses a signature whose R carries a small-order component, as OpenSSL does', () => {
    // r·B + T with T of small order (4): the cofactored equation (noble's) holds, the cofactorless one (OpenSSL's) does not.
    const Point = ed25519.ExtendedPoint;
    const priv = new Uint8Array(32).fill(7);
    const { scalar: a, pointBytes: A } =
      ed25519.utils.getExtendedPublicKey(priv);
    const T = Point.fromHex(
      '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
    );
    expect(T.multiplyUnsafe(8n).equals(Point.ZERO)).toBe(true);
    const m = new TextEncoder().encode('a torsion component in R');
    const R = Point.BASE.multiply(12345678901234567890n).add(T).toRawBytes();
    const k =
      BigInt(
        '0x' +
          Buffer.from(sha512(new Uint8Array([...R, ...A, ...m])))
            .reverse()
            .toString('hex'),
      ) % L;
    const torsion =
      Buffer.from(R).toString('hex') +
      le((12345678901234567890n + k * a) % L).toString('hex');
    const key = Buffer.from(A).toString('hex');
    expect(ed25519.verify(torsion, m, key, { zip215: false })).toBe(true);
    expect(nodeVerify(m, torsion, key)).toBe(false);
    expect(browserVerify(m, torsion, key)).toBe(false);
    // The same key's honest signature passes both.
    const honest = Buffer.from(ed25519.sign(m, priv)).toString('hex');
    expect([nodeVerify(m, honest, key), browserVerify(m, honest, key)]).toEqual(
      [true, true],
    );
  });

  it('refuses a small-order public key, as the verifier does since 1.4.2 (OpenSSL alone accepts it)', () => {
    const identity = '01' + '00'.repeat(31);
    const degenerate = identity + '00'.repeat(32); // R = identity, S = 0: [0]B = O + [k]O for any message
    const m = new TextEncoder().encode('any message at all');
    expect(nodeVerify(m, degenerate, identity)).toBe(false);
    expect(browserVerify(m, degenerate, identity)).toBe(false);
  });

  it('refuses R = identity with a valid S under an ordinary key, as the verifier does since 1.4.2', () => {
    // From the package's tests/ed25519.spec.ts: [S]B = [k]A = R + [k]A holds, so a cofactorless check alone accepts it.
    const seed = new Uint8Array(32).fill(9);
    const { scalar: a, pointBytes: A } =
      ed25519.utils.getExtendedPublicKey(seed);
    const R = Buffer.from('01' + '00'.repeat(31), 'hex');
    const m = new TextEncoder().encode('identity R');
    const k =
      BigInt(
        '0x' +
          Buffer.from(sha512(new Uint8Array([...R, ...A, ...m])))
            .reverse()
            .toString('hex'),
      ) % L;
    const sig = R.toString('hex') + le((k * a) % L).toString('hex');
    const key = Buffer.from(A).toString('hex');
    expect(nodeVerify(m, sig, key)).toBe(false); // 1.4.1 (OpenSSL alone) accepted it
    expect(browserVerify(m, sig, key)).toBe(false);
  });

  it('refuses non-canonical encodings (y >= p) of a public key and of R, each alone', () => {
    // From the package's tests/ed25519.spec.ts: y = p + 1, a non-canonical encoding of the identity.
    const nonCanonical = 'ee' + 'ff'.repeat(30) + '7f';
    expect(() => ed25519.ExtendedPoint.fromHex(nonCanonical)).toThrow();
    const ordinaryKey = Buffer.from(
      ed25519.getPublicKey(new Uint8Array(32).fill(9)),
    ).toString('hex');
    const ordinaryR = Buffer.from(
      ed25519.getPublicKey(new Uint8Array(32).fill(3)),
    ).toString('hex');
    const m = new Uint8Array([1]);
    // A canonical, ordinary R with a non-canonical key.
    expect(nodeVerify(m, ordinaryR + '00'.repeat(32), nonCanonical)).toBe(
      false,
    );
    expect(browserVerify(m, ordinaryR + '00'.repeat(32), nonCanonical)).toBe(
      false,
    );
    // A non-canonical R with an ordinary key.
    expect(nodeVerify(m, nonCanonical + '00'.repeat(32), ordinaryKey)).toBe(
      false,
    );
    expect(browserVerify(m, nonCanonical + '00'.repeat(32), ordinaryKey)).toBe(
      false,
    );
  });

  it('accepts the valid one (so the cases above are not all false)', () => {
    expect(browserVerify(message, sig, pub)).toBe(true);
  });

  it.each([
    ['text', 'Witnium Chain åäö'],
    ['bytes', new Uint8Array([0, 1, 2, 255])],
  ])('SHA-256 of %s', (_k, data) => {
    expect(browserHash('sha256').update(data).digest('hex')).toBe(
      createHash('sha256').update(data).digest('hex'),
    );
  });

  it('refuses anything but sha256 with hex', () => {
    expect(() => browserHash('sha512')).toThrow();
    expect(() => browserHash('sha256').digest('base64')).toThrow();
  });
});
