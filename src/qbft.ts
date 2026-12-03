/**
 * Besu QBFT headers: extraData decoding, the on-chain block hash, and the
 * committed seals.
 *
 * QBFT extraData is RLP([vanity(32), validators[], vote, round, seals[]]):
 *   - vote is [] or [candidate address, 0xff (add) | 0x (remove)]
 *   - round is an RLP integer scalar
 *   - each seal is a 65-byte secp256k1 signature r ‖ s ‖ recoveryId
 *
 * Besu hashes two forms of the header (BftBlockHashing, QbftExtraDataCodec):
 *   - the block hash: extraData re-encoded without seals and with round 0;
 *   - the committed-seal digest: extraData re-encoded without seals but
 *     with the real round. Each validator's committed seal signs it.
 *
 * This is an independent implementation of the encoding Witnium Chain's
 * indexer uses; the verifier's tests run
 * it against production chain-2360 headers.
 */

import {
  RlpStructuredData,
  decodeRlp,
  encodeRlp,
  getBytes,
  hexlify,
  keccak256,
  recoverAddress,
  toBeArray,
  toBeHex,
} from 'ethers';
import type { BesuHeader } from './pack-types';

export interface QbftVote {
  candidate: string;
  /** true: vote to add the candidate; false: vote to remove it. */
  add: boolean;
}

export interface QbftExtraData {
  vanity: string;
  /** Lowercase, in header order. */
  validators: string[];
  vote: QbftVote | null;
  round: number;
  seals: string[];
}

export class HeaderError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'HeaderError';
  }
}

function asBytes(value: RlpStructuredData, what: string): string {
  if (typeof value !== 'string') throw new HeaderError(`QBFT extraData: ${what} is a list`);
  return value;
}

function asList(value: RlpStructuredData, what: string): RlpStructuredData[] {
  if (!Array.isArray(value)) throw new HeaderError(`QBFT extraData: ${what} is not a list`);
  return value;
}

export function decodeExtraData(extraData: string): QbftExtraData {
  let decoded: RlpStructuredData;
  try {
    decoded = decodeRlp(extraData);
  } catch (e) {
    throw new HeaderError(`QBFT extraData is not RLP: ${(e as Error).message}`);
  }
  const fields = asList(decoded, 'extraData');
  if (fields.length !== 5) {
    throw new HeaderError(`QBFT extraData has ${fields.length} fields, expected 5`);
  }
  const [vanity, validators, vote, round, seals] = fields;
  const validatorList = asList(validators, 'validators').map((v, i) => {
    const bytes = asBytes(v, `validator ${i}`);
    if (getBytes(bytes).length !== 20) throw new HeaderError(`QBFT extraData: validator ${i} is not 20 bytes`);
    return bytes.toLowerCase();
  });
  const voteList = asList(vote, 'vote');
  let parsedVote: QbftVote | null = null;
  if (voteList.length === 2) {
    const candidate = asBytes(voteList[0], 'vote candidate');
    const type = asBytes(voteList[1], 'vote type');
    if (getBytes(candidate).length !== 20) throw new HeaderError('QBFT extraData: vote candidate is not 20 bytes');
    if (type !== '0xff' && type !== '0x') throw new HeaderError(`QBFT extraData: unknown vote type ${type}`);
    parsedVote = { candidate: candidate.toLowerCase(), add: type === '0xff' };
  } else if (voteList.length !== 0) {
    throw new HeaderError(`QBFT extraData: vote has ${voteList.length} fields`);
  }
  const roundBytes = asBytes(round, 'round');
  return {
    vanity: asBytes(vanity, 'vanity'),
    validators: validatorList,
    vote: parsedVote,
    round: roundBytes === '0x' ? 0 : Number(BigInt(roundBytes)),
    seals: asList(seals, 'seals').map((s, i) => asBytes(s, `seal ${i}`)),
  };
}

function rlpExtraData(x: QbftExtraData, form: 'block-hash' | 'committed-seal'): string {
  const vote = x.vote ? [x.vote.candidate, x.vote.add ? '0xff' : '0x'] : [];
  const round = form === 'block-hash' || x.round === 0 ? '0x' : toBeHex(x.round);
  return encodeRlp([x.vanity, x.validators, vote, round, []]);
}

const scalar = (hex: string): string => hexlify(toBeArray(BigInt(hex)));

function headerRlp(h: BesuHeader, extraData: string): string {
  const fields: RlpStructuredData[] = [
    h.parentHash,
    h.sha3Uncles,
    h.miner,
    h.stateRoot,
    h.transactionsRoot,
    h.receiptsRoot,
    h.logsBloom,
    scalar(h.difficulty),
    scalar(h.number),
    scalar(h.gasLimit),
    scalar(h.gasUsed),
    scalar(h.timestamp),
    extraData,
    h.mixHash,
    h.nonce,
  ];
  // Fork fields appear in fork order, each from its activation on, never
  // with a gap.
  const optional: Array<[keyof BesuHeader, 'scalar' | 'bytes']> = [
    ['baseFeePerGas', 'scalar'],
    ['withdrawalsRoot', 'bytes'],
    ['blobGasUsed', 'scalar'],
    ['excessBlobGas', 'scalar'],
    ['parentBeaconBlockRoot', 'bytes'],
    ['requestsHash', 'bytes'],
  ];
  let ended = false;
  for (const [field, kind] of optional) {
    const value = h[field];
    if (value === undefined) {
      ended = true;
      continue;
    }
    if (ended) throw new HeaderError(`header ${h.number}: ${field} present after an absent earlier fork field`);
    fields.push(kind === 'scalar' ? scalar(value) : value);
  }
  return encodeRlp(fields);
}

/** Besu's on-chain hash of a QBFT header. */
export function blockHash(h: BesuHeader): string {
  return keccak256(headerRlp(h, rlpExtraData(decodeExtraData(h.extraData), 'block-hash')));
}

/** The digest each committed seal signs. */
export function committedSealDigest(h: BesuHeader): string {
  return keccak256(headerRlp(h, rlpExtraData(decodeExtraData(h.extraData), 'committed-seal')));
}

/** The lowercase addresses that produced the header's committed seals, in order. */
export function sealSigners(h: BesuHeader): string[] {
  const digest = committedSealDigest(h);
  return decodeExtraData(h.extraData).seals.map((seal, i) => {
    const bytes = getBytes(seal);
    if (bytes.length !== 65 || bytes[64] > 1) throw new HeaderError(`header ${h.number}: seal ${i} is malformed`);
    return recoverAddress(digest, {
      r: hexlify(bytes.slice(0, 32)),
      s: hexlify(bytes.slice(32, 64)),
      v: 27 + bytes[64],
    }).toLowerCase();
  });
}

/** QBFT quorum for a validator set of size n: ⌈2n/3⌉. */
export function quorum(n: number): number {
  return Math.ceil((2 * n) / 3);
}

export function headerNumber(h: BesuHeader): number {
  const n = BigInt(h.number);
  if (n > BigInt(Number.MAX_SAFE_INTEGER)) throw new HeaderError(`header number ${h.number} is too large`);
  return Number(n);
}

export function headerTimestamp(h: BesuHeader): number {
  return Number(BigInt(h.timestamp));
}
