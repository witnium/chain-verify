import { ed25519 } from '@noble/curves/ed25519';
import { sha512 } from '@noble/hashes/sha512';

const Point = ed25519.ExtendedPoint;
const L = ed25519.CURVE.n;
const HEX = /^([0-9a-fA-F]{2})*$/;

/**
 * Ed25519 verification for a raw 32-byte public key + 64-byte signature, in
 * plain JavaScript (@noble/curves), so the verifier runs unchanged in Node and
 * in browsers. False on any failure. Its answers are OpenSSL's (RFC 8032,
 * cofactorless) plus two refusals:
 *
 * - RFC 8032 decoding: A and R canonical point encodings (y < p; not x = 0
 *   with the sign bit set), S < L;
 * - A and R not of small order ([8]P ≠ 0). OpenSSL accepts e.g. the identity
 *   key 01 00…00 with R = identity and S = 0 for every message, and registry
 *   signing keys come from chain data, where no contract can check Ed25519
 *   points;
 * - the cofactorless equation, checked as OpenSSL does: with
 *   k = SHA-512(R ‖ A ‖ M) mod L, [S]B − [k]A must encode exactly as R. The
 *   cofactored equation (noble's own verify) also accepts an R that carries a
 *   small-order component; this does not.
 */
export function ed25519Verify(message: Uint8Array, signatureHex: string, publicKeyHex: string): boolean {
  const sigHex = stripHex(signatureHex);
  const pubHex = stripHex(publicKeyHex);
  if (sigHex.length !== 128 || pubHex.length !== 64 || !HEX.test(sigHex) || !HEX.test(pubHex)) return false;
  const sig = hexBytes(sigHex);
  const pub = hexBytes(pubHex);
  const Rbytes = sig.subarray(0, 32);
  let A: InstanceType<typeof Point>;
  let R: InstanceType<typeof Point>;
  try {
    // fromHex decodes as RFC 8032 (zip215 off): y < p, and not x = 0 with the sign bit set.
    A = Point.fromHex(pub);
    R = Point.fromHex(Rbytes);
  } catch {
    return false;
  }
  if (A.isSmallOrder() || R.isSmallOrder()) return false;
  const S = littleEndian(sig.subarray(32));
  if (S >= L) return false;
  const hashed = new Uint8Array(64 + message.length);
  hashed.set(Rbytes, 0);
  hashed.set(pub, 32);
  hashed.set(message, 64);
  const k = littleEndian(sha512(hashed)) % L;
  const check = Point.BASE.multiplyUnsafe(S).subtract(A.multiplyUnsafe(k)).toRawBytes();
  return check.every((b, i) => b === Rbytes[i]);
}

function stripHex(hex: string): string {
  return hex.startsWith('0x') ? hex.slice(2) : hex;
}

function hexBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  return out;
}

function littleEndian(bytes: Uint8Array): bigint {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(bytes[i]);
  return n;
}
