/**
 * Replaces @witnium/chain-verify's dist/ed25519.js, which wraps Node's crypto.verify
 * (OpenSSL). Same contract: a raw 32-byte public key and a 64-byte signature,
 * false on any failure, and the same answers as OpenSSL:
 *
 * - RFC 8032 decoding (zip215: false): S < L, canonical point encodings;
 * - the cofactorless equation [S]B = R + [k]A, exactly. @noble/curves checks the
 *   cofactored one (multiplied by 8), which also accepts an R carrying a
 *   small-order component; OpenSSL refuses it, so this does too.
 *
 * - no small-order public key and no small-order R. OpenSSL accepts degenerate
 *   signatures with them (the identity key with R = identity and S = 0 verifies
 *   any message; so does R = identity with S = k·a under an ordinary key).
 *   the verifier refuses both from 1.4.2; @noble/curves refuses only the
 *   key. The page refuses both, so it is never looser than the command line.
 */
import { ed25519 } from '@noble/curves/ed25519';
import { sha512 } from '@noble/hashes/sha512';
import { hexToBytes } from '@noble/hashes/utils';

const strip = (hex: string) => (hex.startsWith('0x') ? hex.slice(2) : hex);
const HEX = /^([0-9a-fA-F]{2})*$/;
const Point = ed25519.ExtendedPoint;
const L = ed25519.CURVE.n;

/** Little-endian bytes as a number. */
function le(bytes: Uint8Array): bigint {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(bytes[i]!);
  return n;
}

export function ed25519Verify(message: Uint8Array, signatureHex: string, publicKeyHex: string): boolean {
  const sigHex = strip(signatureHex);
  const pubHex = strip(publicKeyHex);
  if (!HEX.test(sigHex) || !HEX.test(pubHex) || sigHex.length !== 128 || pubHex.length !== 64) return false;
  try {
    if (!ed25519.verify(sigHex, message, pubHex, { zip215: false })) return false;
    const sig = hexToBytes(sigHex);
    const pub = hexToBytes(pubHex);
    const Rbytes = sig.subarray(0, 32);
    const R = Point.fromHex(Rbytes);
    const A = Point.fromHex(pub);
    if (R.isSmallOrder() || A.isSmallOrder()) return false;
    const S = le(sig.subarray(32));
    const k = le(sha512(new Uint8Array([...Rbytes, ...pub, ...message]))) % L;
    return Point.BASE.multiplyUnsafe(S).equals(R.add(A.multiplyUnsafe(k)));
  } catch {
    return false;
  }
}
