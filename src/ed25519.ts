import { createPublicKey, verify as cryptoVerify } from 'crypto';
import { ed25519 } from '@noble/curves/ed25519';

const SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

/**
 * Ed25519 verification for a raw 32-byte public key + 64-byte signature.
 *
 * Refuses, before the signature check, a public key or a signature R that
 * is not the canonical encoding of a point of other than small order.
 * OpenSSL (cofactorless RFC 8032) accepts e.g. the identity key 01 00…00
 * with R = identity and S = 0 for every message, and registry signing keys
 * come from chain data, where no contract can check Ed25519 points.
 * Then wraps the raw pubkey in the standard SPKI prefix so Node's
 * crypto.verify (cofactorless, so a torsion component in R fails) checks it.
 */
export function ed25519Verify(
  message: Uint8Array,
  signatureHex: string,
  publicKeyHex: string,
): boolean {
  try {
    const sig = Buffer.from(stripHex(signatureHex), 'hex');
    const pub = Buffer.from(stripHex(publicKeyHex), 'hex');
    if (sig.length !== 64) return false;
    if (pub.length !== 32) return false;

    if (!isCanonicalNotSmallOrder(pub) || !isCanonicalNotSmallOrder(sig.subarray(0, 32))) return false;

    const spki = Buffer.concat([SPKI_PREFIX, pub]);
    const key = createPublicKey({ key: spki, format: 'der', type: 'spki' });

    return cryptoVerify(null, Buffer.from(message), key, sig);
  } catch {
    return false;
  }
}

/**
 * A canonical point encoding (fromHex rejects y >= p by default) of a point
 * that is not of small order ([8]P != 0). Mixed-order points pass here; the
 * cofactorless check below refuses a torsion component in R.
 */
function isCanonicalNotSmallOrder(bytes: Uint8Array): boolean {
  try {
    return !ed25519.ExtendedPoint.fromHex(bytes).isSmallOrder();
  } catch {
    return false;
  }
}

function stripHex(hex: string): string {
  return hex.startsWith('0x') ? hex.slice(2) : hex;
}
