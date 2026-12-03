/**
 * The one part of Node's `crypto` that @witnium/chain-verify uses outside ed25519.js
 * (which is replaced whole, see ed25519.ts): a synchronous SHA-256 with hex
 * output. Anything else throws, so a verifier release that starts using more of
 * `crypto` fails loudly in the page instead of computing something else.
 */
import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils';

type Hash = { update(data: string | Uint8Array): Hash; digest(encoding: string): string };

export function createHash(algorithm: string): Hash {
  if (algorithm !== 'sha256') throw new Error(`the browser build provides only sha256, not ${algorithm}`);
  const h = sha256.create();
  const api: Hash = {
    update(data) {
      h.update(typeof data === 'string' ? utf8ToBytes(data) : data);
      return api;
    },
    digest(encoding) {
      if (encoding !== 'hex') throw new Error(`the browser build provides only hex digests, not ${encoding}`);
      return bytesToHex(h.digest());
    },
  };
  return api;
}
