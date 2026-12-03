/**
 * Merkle-Patricia trie inclusion proofs (Ethereum yellow paper, appendix D),
 * as used for a block's transactionsRoot and receiptsRoot.
 *
 * A proof is the list of RLP-encoded trie nodes on the path from the root
 * to the key, in path order. Every node referenced by hash must be the next
 * proof element and hash to that reference; a node shorter than 32 bytes is
 * embedded in its parent and is not a separate proof element. A proof with
 * a missing, extra, or mismatching node is rejected.
 */

import { decodeRlp, encodeRlp, getBytes, keccak256, RlpStructuredData } from 'ethers';

export class MptProofError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'MptProofError';
  }
}

function toNibbles(bytes: Uint8Array): number[] {
  const out: number[] = [];
  for (const b of bytes) out.push(b >> 4, b & 0x0f);
  return out;
}

/** Hex-prefix decoding of a leaf or extension path. */
function decodePath(encoded: RlpStructuredData): { path: number[]; leaf: boolean } {
  if (typeof encoded !== 'string') throw new MptProofError('node path is a list');
  const nibbles = toNibbles(getBytes(encoded));
  if (nibbles.length === 0) throw new MptProofError('empty node path');
  const flag = nibbles[0];
  if (flag > 3) throw new MptProofError(`invalid hex-prefix flag ${flag}`);
  const leaf = flag >= 2;
  const odd = flag % 2 === 1;
  if (!odd && nibbles[1] !== 0) throw new MptProofError('non-zero hex-prefix padding');
  return { path: nibbles.slice(odd ? 1 : 2), leaf };
}

/** The RLP key under which item `index` of a block is stored. */
export function indexKey(index: number): Uint8Array {
  if (!Number.isSafeInteger(index) || index < 0) {
    throw new MptProofError(`invalid trie index ${index}`);
  }
  return getBytes(encodeRlp(index === 0 ? '0x' : '0x' + toEvenHex(index)));
}

function toEvenHex(n: number): string {
  const h = n.toString(16);
  return h.length % 2 === 0 ? h : '0' + h;
}

/**
 * Prove that `key` maps to a value under `root`. Returns the value (0x hex).
 * Throws MptProofError for any proof that does not establish exactly that.
 */
export function verifyMptProof(root: string, key: Uint8Array, proof: readonly string[]): string {
  const keyNibbles = toNibbles(key);
  let used = 0;
  let pos = 0;

  const load = (hash: string): RlpStructuredData => {
    if (used >= proof.length) throw new MptProofError('proof ends before the key is reached');
    const encoded = proof[used++];
    if (keccak256(encoded) !== hash.toLowerCase()) {
      throw new MptProofError(`proof node ${used - 1} does not hash to its reference`);
    }
    return decodeRlp(encoded);
  };

  const resolve = (ref: RlpStructuredData): RlpStructuredData => {
    if (Array.isArray(ref)) {
      if (getBytes(encodeRlp(ref)).length >= 32) {
        throw new MptProofError('embedded node is 32 bytes or longer');
      }
      return ref;
    }
    const bytes = getBytes(ref);
    if (bytes.length === 0) throw new MptProofError('key is absent from the trie');
    if (bytes.length !== 32) throw new MptProofError('child reference is neither a hash nor a node');
    return load(ref);
  };

  let node = load(root);
  for (;;) {
    if (!Array.isArray(node)) throw new MptProofError('trie node is not a list');
    if (node.length === 17) {
      if (pos === keyNibbles.length) {
        const value = node[16];
        if (typeof value !== 'string' || getBytes(value).length === 0) {
          throw new MptProofError('key is absent from the trie');
        }
        return finish(value);
      }
      node = resolve(node[keyNibbles[pos]]);
      pos += 1;
      continue;
    }
    if (node.length === 2) {
      const { path, leaf } = decodePath(node[0]);
      const rest = keyNibbles.slice(pos, pos + path.length);
      if (rest.length !== path.length || rest.some((n, i) => n !== path[i])) {
        throw new MptProofError('key is absent from the trie');
      }
      pos += path.length;
      if (leaf) {
        if (pos !== keyNibbles.length) throw new MptProofError('key is absent from the trie');
        const value = node[1];
        if (typeof value !== 'string') throw new MptProofError('leaf value is a list');
        return finish(value);
      }
      node = resolve(node[1]);
      continue;
    }
    throw new MptProofError(`trie node has ${node.length} items`);
  }

  function finish(value: string): string {
    if (used !== proof.length) {
      throw new MptProofError(`proof has ${proof.length - used} unused node(s)`);
    }
    return value.toLowerCase();
  }
}
