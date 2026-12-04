/**
 * ed25519Verify (pure @noble/curves) on degenerate inputs that OpenSSL alone
 * accepts or rejects, and against Node's OpenSSL crypto.verify on random
 * valid and tampered signatures: the same answers except the small-order
 * refusals. Vectors: the browser shim tests of Witnium's verification pages
 * (web/test/shims.test.ts up to 1.4.3, 2026-12-02).
 */
import { createHash, createPublicKey, generateKeyPairSync, randomBytes, sign, verify } from 'crypto';
import { ed25519 } from '@noble/curves/ed25519';
import { ed25519Verify } from '../src/ed25519';

const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const IDENTITY = '01' + '00'.repeat(31);
const L = ed25519.CURVE.n;
const le = (b: Uint8Array) => BigInt('0x' + hex(Uint8Array.from(b).reverse()));
const le32 = (n: bigint) => Uint8Array.from(Buffer.from(n.toString(16).padStart(64, '0'), 'hex').reverse());

describe('ed25519Verify', () => {
  it('verifies an ordinary signature and refuses it on another message', () => {
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const pub = publicKey.export({ format: 'der', type: 'spki' }).subarray(12);
    const msg = new TextEncoder().encode('hello');
    const sig = sign(null, msg, privateKey);
    expect(ed25519Verify(msg, hex(sig), hex(pub))).toBe(true);
    expect(ed25519Verify(new TextEncoder().encode('hellO'), hex(sig), hex(pub))).toBe(false);
  });

  it('refuses the identity public key with R = identity, S = 0, for any message', () => {
    for (const m of ['', 'anything', 'a witness payload']) {
      expect(ed25519Verify(new TextEncoder().encode(m), IDENTITY + '00'.repeat(32), IDENTITY)).toBe(false);
      // OpenSSL alone accepts it: the refusal is this verifier's policy.
      expect(openssl(new TextEncoder().encode(m), IDENTITY + '00'.repeat(32), IDENTITY)).toBe(true);
    }
  });

  it('refuses every small-order public key', () => {
    const points = smallOrderPoints();
    expect(new Set(points).size).toBe(8);
    for (const p of points) {
      expect(ed25519Verify(new Uint8Array([1]), IDENTITY + '00'.repeat(32), p)).toBe(false);
    }
  });

  it('refuses R = identity with a valid S under an ordinary key (OpenSSL alone accepts it)', () => {
    const { a, A } = keyFromSeed(new Uint8Array(32).fill(9));
    const R = Uint8Array.from(Buffer.from(IDENTITY, 'hex'));
    const M = new TextEncoder().encode('identity R');
    const k = le(createHash('sha512').update(R).update(A).update(M).digest()) % L;
    const S = (k * a) % L; // [S]B = [k]A = R + [k]A
    expect(ed25519Verify(M, IDENTITY + hex(le32(S)), hex(A))).toBe(false);
    expect(openssl(M, IDENTITY + hex(le32(S)), hex(A))).toBe(true);
  });

  it('refuses non-canonical encodings (y >= p) of a public key and of R', () => {
    // y = p + 1: a non-canonical encoding of the identity.
    const NONCANONICAL_IDENTITY = 'ee' + 'ff'.repeat(30) + '7f';
    expect(() => ed25519.ExtendedPoint.fromHex(NONCANONICAL_IDENTITY)).toThrow();
    const { A } = keyFromSeed(new Uint8Array(32).fill(9));
    // Each operand alone: a canonical, ordinary R with a non-canonical key, and
    // a non-canonical R with an ordinary key.
    const ordinaryR = hex(keyFromSeed(new Uint8Array(32).fill(3)).A);
    expect(ed25519Verify(new Uint8Array([1]), ordinaryR + '00'.repeat(32), NONCANONICAL_IDENTITY)).toBe(false);
    expect(ed25519Verify(new Uint8Array([1]), NONCANONICAL_IDENTITY + '00'.repeat(32), hex(A))).toBe(false);
  });

  it('refuses a signature whose R carries a small-order component', () => {
    const { a, A } = keyFromSeed(new Uint8Array(32).fill(7));
    const T = ed25519.ExtendedPoint.fromHex('26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05');
    const r = 12345678901234567890n;
    const Rp = ed25519.ExtendedPoint.BASE.multiply(r).add(T).toRawBytes();
    const M = new TextEncoder().encode('a torsion component in R');
    const k = le(createHash('sha512').update(Rp).update(A).update(M).digest()) % L;
    const S = (r + k * a) % L;
    expect(ed25519Verify(M, hex(Rp) + hex(le32(S)), hex(A))).toBe(false);
    // The cofactored equation (noble's own verify) accepts it; OpenSSL does not.
    expect(ed25519.verify(hex(Rp) + hex(le32(S)), M, hex(A), { zip215: false })).toBe(true);
    expect(openssl(M, hex(Rp) + hex(le32(S)), hex(A))).toBe(false);
  });

  it('refuses S >= L (the S + L malleation of a valid signature)', () => {
    const { pub, priv } = keyPair();
    const M = new TextEncoder().encode('malleable?');
    const sig = sign(null, M, priv);
    const S = le(sig.subarray(32));
    const malleated = hex(sig.subarray(0, 32)) + hex(le32(S + L));
    expect(ed25519Verify(M, hex(sig), pub)).toBe(true);
    expect(ed25519Verify(M, malleated, pub)).toBe(false);
    expect(openssl(M, malleated, pub)).toBe(false);
  });

  it('takes 0x-prefixed or bare hex, and refuses wrong lengths and non-hex', () => {
    const { pub, priv } = keyPair();
    const M = new TextEncoder().encode('formats');
    const sig = hex(sign(null, M, priv));
    expect(ed25519Verify(M, '0x' + sig, '0x' + pub)).toBe(true);
    expect(ed25519Verify(M, sig.slice(2), pub)).toBe(false);
    expect(ed25519Verify(M, sig + '00', pub)).toBe(false);
    expect(ed25519Verify(M, sig, pub.slice(2))).toBe(false);
    expect(ed25519Verify(M, 'zz' + sig.slice(2), pub)).toBe(false);
    expect(ed25519Verify(M, sig, 'zz' + pub.slice(2))).toBe(false);
  });

  it("answers as OpenSSL's crypto.verify on random valid and tampered signatures", () => {
    let checked = 0;
    for (let n = 0; n < 64; n++) {
      const { pub, priv } = keyPair();
      const other = keyPair().pub;
      const M = randomBytes(n);
      const sig = sign(null, M, priv);
      const flip = (b: Buffer, i: number) => {
        const c = Buffer.from(b);
        c[i % c.length] ^= 1 << (i % 8);
        return c;
      };
      const cases: Array<[Uint8Array, string, string]> = [
        [M, hex(sig), pub],
        [flip(Buffer.concat([M, Buffer.from([0])]), n), hex(sig), pub],
        [M, hex(flip(sig, n)), pub],
        [M, hex(flip(sig, 32 + n)), pub],
        [M, hex(sig), hex(flip(Buffer.from(pub, 'hex'), n))],
        [M, hex(sig), other],
      ];
      for (const [m, s, k] of cases) {
        expect(ed25519Verify(m, s, k)).toBe(openssl(m, s, k));
        checked += 1;
      }
      expect(ed25519Verify(M, hex(sig), pub)).toBe(true);
    }
    expect(checked).toBe(64 * 6);
  });

  it('answers as OpenSSL for a key with a small-order component (cofactorless in A too)', () => {
    // A' = aB + T, T of order 8, is not of small order, so neither refusal
    // applies. An S = r + k·a satisfies [S]B = R + [k]A' exactly when
    // [k]T = 0, i.e. k ≡ 0 mod 8: both implementations must agree every time.
    const { a } = keyFromSeed(new Uint8Array(32).fill(5));
    const T = ed25519.ExtendedPoint.fromHex('26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05');
    const Ap = ed25519.ExtendedPoint.BASE.multiply(a).add(T).toRawBytes();
    const r = 987654321n;
    const R = ed25519.ExtendedPoint.BASE.multiply(r).toRawBytes();
    const answers = new Set<boolean>();
    for (let i = 0; i < 64; i++) {
      const M = new TextEncoder().encode(`mixed-order key ${i}`);
      const k = le(createHash('sha512').update(R).update(Ap).update(M).digest()) % L;
      const sig = hex(R) + hex(le32((r + k * a) % L));
      const ours = ed25519Verify(M, sig, hex(Ap));
      expect(ours).toBe(openssl(M, sig, hex(Ap)));
      answers.add(ours);
    }
    expect([...answers].sort()).toEqual([false, true]);
  });
});

/** Node's crypto.verify (OpenSSL) on a raw key, false where it throws. */
function openssl(message: Uint8Array, signatureHex: string, publicKeyHex: string): boolean {
  try {
    const spki = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(publicKeyHex, 'hex')]);
    return verify(null, message, createPublicKey({ key: spki, format: 'der', type: 'spki' }), Buffer.from(signatureHex, 'hex'));
  } catch {
    return false;
  }
}

function keyPair(): { pub: string; priv: ReturnType<typeof generateKeyPairSync>['privateKey'] } {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return { pub: hex(publicKey.export({ format: 'der', type: 'spki' }).subarray(12)), priv: privateKey };
}

/**
 * The eight small-order points' canonical encodings (libsodium's blocklist):
 * the identity, the point of order 2, two of order 4, four of order 8.
 */
function smallOrderPoints(): string[] {
  const points = [
    '0100000000000000000000000000000000000000000000000000000000000000',
    'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
    '0000000000000000000000000000000000000000000000000000000000000000',
    '0000000000000000000000000000000000000000000000000000000000000080',
    '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
    '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85',
    'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
    'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa',
  ];
  for (const p of points) expect(ed25519.ExtendedPoint.fromHex(p).isSmallOrder()).toBe(true);
  return points;
}

/** RFC 8032 key derivation: the secret scalar a and the public key A. */
function keyFromSeed(seed: Uint8Array): { a: bigint; A: Uint8Array } {
  const h = createHash('sha512').update(seed).digest();
  h[0] &= 248;
  h[31] &= 127;
  h[31] |= 64;
  const a = le(h.subarray(0, 32)) % L;
  return { a, A: ed25519.ExtendedPoint.BASE.multiply(a).toRawBytes() };
}
