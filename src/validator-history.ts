/**
 * The validator-set history (SPEC.md): an
 * append-only hash chain of validator-set entries, committed by every
 * history-bearing anchor as one leaf.
 *
 *   entry_0 = abi.encode(uint256 0, bytes32 genesisHash, address[] S0)
 *   entry_i = abi.encode(uint256 voteHeight, bytes32 voteHeaderHash,
 *                        uint256 activationHeight, bytes32 activationHeaderHash,
 *                        address[] S_i)                               (i ≥ 1)
 *   c_0 = keccak256(0x02 ‖ entry_0),  c_i = keccak256(0x02 ‖ c_{i−1} ‖ entry_i)
 *   leaf = keccak256(0x02 ‖ c_n ‖ uint256 n ‖ uint256 checkpointHeight)
 *
 * The frozen transition rule: header h's embedded validator list is h's
 * actual signing set; a transition is recorded at the first header T whose
 * list differs from its parent's (activationHeight = T), and T − 1 carries
 * the decisive vote for exactly the one added or removed address
 * (voteHeight = T − 1). An entry belongs to the history at checkpoint h iff
 * its voteHeight ≤ h (S9); genesis always does.
 */

import { AbiCoder, concat, keccak256, toBeHex } from 'ethers';
import type { BesuHeader, HistoryEntry, TransitionEntry } from './pack-types';
import { blockHash, decodeExtraData, headerNumber, quorum, sealSigners } from './qbft';

export const HISTORY_TAG = '0x02';

export class HistoryError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'HistoryError';
  }
}

const abi = AbiCoder.defaultAbiCoder();

/** Sorted, lowercase, unique, non-empty. Throws otherwise. */
export function canonicalSet(validators: readonly string[]): string[] {
  const set = validators.map((v) => {
    if (!/^0x[0-9a-fA-F]{40}$/.test(v)) throw new HistoryError(`invalid validator address ${v}`);
    return v.toLowerCase();
  });
  set.sort();
  for (let i = 1; i < set.length; i++) {
    if (set[i] === set[i - 1]) throw new HistoryError(`duplicate validator ${set[i]}`);
  }
  if (set.length === 0) throw new HistoryError('empty validator set');
  return set;
}

function sameSet(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

export function encodeEntry(entry: HistoryEntry): string {
  if (entry.index === 0) {
    return abi.encode(['uint256', 'bytes32', 'address[]'], [0, entry.activationHeaderHash, entry.validators]);
  }
  const e = entry as TransitionEntry;
  return abi.encode(
    ['uint256', 'bytes32', 'uint256', 'bytes32', 'address[]'],
    [e.voteHeight, e.voteHeaderHash, e.activationHeight, e.activationHeaderHash, e.validators],
  );
}

/** c_0 … c_N for a complete entry list. Validates the list's structure. */
export function chainHashes(entries: readonly HistoryEntry[]): string[] {
  if (entries.length === 0) throw new HistoryError('validator history has no genesis entry');
  const out: string[] = [];
  entries.forEach((entry, i) => {
    if (entry.index !== i) throw new HistoryError(`history entry at position ${i} has index ${entry.index}`);
    const set = canonicalSet(entry.validators);
    if (!sameSet(set, entry.validators)) {
      throw new HistoryError(`history entry ${i}: validators are not sorted lowercase`);
    }
    if (i === 0) {
      if (entry.activationHeight !== 0) throw new HistoryError('genesis entry activationHeight is not 0');
      out.push(keccak256(concat([HISTORY_TAG, encodeEntry(entry)])));
      return;
    }
    const t = entry as TransitionEntry;
    const prev = entries[i - 1];
    if (t.activationHeight !== t.voteHeight + 1) {
      throw new HistoryError(`history entry ${i}: activationHeight is not voteHeight + 1`);
    }
    if (t.voteHeight < (prev.index === 0 ? 0 : (prev as TransitionEntry).activationHeight)) {
      throw new HistoryError(`history entry ${i}: vote precedes the previous activation`);
    }
    out.push(keccak256(concat([HISTORY_TAG, out[i - 1], encodeEntry(entry)])));
  });
  return out;
}

export function historyLeaf(head: string, n: number, checkpointHeight: number): string {
  return keccak256(concat([HISTORY_TAG, head, toBeHex(n, 32), toBeHex(checkpointHeight, 32)]));
}

/** Recording height (S9): genesis 0, otherwise voteHeight. */
export function recordingHeight(entry: HistoryEntry): number {
  return entry.index === 0 ? 0 : (entry as TransitionEntry).voteHeight;
}

/** The final entry index committed at checkpoint height h. */
export function committedIndexAt(entries: readonly HistoryEntry[], h: number): number {
  let n = 0;
  for (let i = 1; i < entries.length; i++) {
    if (recordingHeight(entries[i]) <= h) n = i;
    else break;
  }
  return n;
}

/** The signing set at `height`: the latest entry with activationHeight ≤ height. */
export function signingSetAt(entries: readonly HistoryEntry[], height: number): string[] {
  let set: string[] | null = null;
  for (const e of entries) {
    if (e.activationHeight <= height) set = e.validators;
    else break;
  }
  if (!set) throw new HistoryError(`no validator history entry covers block ${height}`);
  return set;
}

/**
 * Verify a header against its actual signing set: the embedded list equals
 * the set, and the committed seals recover to distinct members of it, at
 * least ⌈2n/3⌉ of them.
 */
export function verifySealedBy(header: BesuHeader, signingSet: readonly string[]): void {
  const n = headerNumber(header);
  const embedded = canonicalSet(decodeExtraData(header.extraData).validators);
  if (!sameSet(embedded, signingSet)) {
    throw new HistoryError(`block ${n}: embedded validator list differs from its signing set`);
  }
  const signers = sealSigners(header);
  if (new Set(signers).size !== signers.length) throw new HistoryError(`block ${n}: duplicate committed seals`);
  const outsiders = signers.filter((s) => !signingSet.includes(s));
  if (outsiders.length > 0) throw new HistoryError(`block ${n}: sealed by ${outsiders.join(', ')}, outside its signing set`);
  if (signers.length < quorum(signingSet.length)) {
    throw new HistoryError(
      `block ${n}: ${signers.length} committed seals, quorum of ${signingSet.length} is ${quorum(signingSet.length)}`,
    );
  }
}

/**
 * Check entry i ≥ 1 against its vote and activation headers under the
 * frozen rule. Both headers must already be hash-checked.
 */
export function verifyTransition(
  entries: readonly HistoryEntry[],
  i: number,
  vote: BesuHeader,
  activation: BesuHeader,
): void {
  const t = entries[i] as TransitionEntry;
  if (vote.hash.toLowerCase() !== t.voteHeaderHash || headerNumber(vote) !== t.voteHeight) {
    throw new HistoryError(`history entry ${i}: vote header does not match`);
  }
  if (activation.hash.toLowerCase() !== t.activationHeaderHash || headerNumber(activation) !== t.activationHeight) {
    throw new HistoryError(`history entry ${i}: activation header does not match`);
  }
  if (activation.parentHash.toLowerCase() !== vote.hash.toLowerCase()) {
    throw new HistoryError(`history entry ${i}: activation header is not the vote header's child`);
  }
  const before = entries[i - 1].validators;
  const after = t.validators;
  const added = after.filter((v) => !before.includes(v));
  const removed = before.filter((v) => !after.includes(v));
  if (added.length + removed.length !== 1) {
    throw new HistoryError(`history entry ${i}: the set changes by +${added.length}/−${removed.length}`);
  }
  const changed = added.length === 1 ? added[0] : removed[0];
  const decisive = decodeExtraData(vote.extraData).vote;
  if (!decisive || decisive.candidate !== changed || decisive.add !== (added.length === 1)) {
    throw new HistoryError(`history entry ${i}: block ${t.voteHeight} carries no matching decisive vote`);
  }
  verifySealedBy(vote, before);
  verifySealedBy(activation, after);
}

/** Recompute a header's hash and require it to equal the claimed one. */
export function checkHeaderHash(header: BesuHeader): void {
  if (blockHash(header) !== header.hash.toLowerCase()) {
    throw new HistoryError(`block ${header.number}: hash does not match its fields`);
  }
}
