/**
 * The verifier's QBFT and validator-history code against production
 * chain-2360 headers (genesis plus T−2…T+2 around all ten validator-set
 * transitions, captured read-only on 2026-10-09): every hash recomputes,
 * every transition satisfies the frozen rule, and every header is sealed by
 * a quorum of its actual signing set, including around the removal of the
 * leaked validator at block 2717857.
 */
import { readFileSync } from 'fs';
import { join } from 'path';
import { blockHash, decodeExtraData, headerNumber, sealSigners } from '../src/qbft';
import {
  HistoryError,
  canonicalSet,
  chainHashes,
  checkHeaderHash,
  committedIndexAt,
  historyLeaf,
  signingSetAt,
  verifySealedBy,
  verifyTransition,
} from '../src/validator-history';
import type { BesuHeader, HistoryEntry } from '../src/pack-types';

const headers = JSON.parse(readFileSync(join(__dirname, 'fixtures/prod-transition-headers.json'), 'utf8')) as Record<string, BesuHeader>;
const h = (n: number) => headers[String(n)];
const TRANSITIONS = [96287, 96317, 97335, 123949, 124090, 585620, 585644, 585653, 2717842, 2717857];

function productionHistory(): HistoryEntry[] {
  const entries: HistoryEntry[] = [
    {
      index: 0,
      activationHeight: 0,
      activationHeaderHash: h(0).hash,
      validators: canonicalSet(decodeExtraData(h(0).extraData).validators) as `0x${string}`[],
    },
  ];
  for (const t of TRANSITIONS) {
    entries.push({
      index: entries.length,
      voteHeight: t - 1,
      voteHeaderHash: h(t - 1).hash,
      activationHeight: t,
      activationHeaderHash: h(t).hash,
      validators: canonicalSet(decodeExtraData(h(t).extraData).validators) as `0x${string}`[],
    });
  }
  return entries;
}

describe('production QBFT headers', () => {
  const history = productionHistory();

  it('recompute every header hash', () => {
    for (const header of Object.values(headers)) {
      expect(blockHash(header)).toBe(header.hash);
      checkHeaderHash(header);
    }
  });

  it('verify all ten transitions under the frozen rule', () => {
    expect(() => chainHashes(history)).not.toThrow();
    for (let i = 1; i < history.length; i++) {
      const t = TRANSITIONS[i - 1];
      verifyTransition(history, i, h(t - 1), h(t));
    }
  });

  it('seal every header with a quorum of its actual signing set', () => {
    for (const header of Object.values(headers)) {
      const n = headerNumber(header);
      if (n === 0) continue;
      verifySealedBy(header, signingSetAt(history, n));
    }
  });

  it('reject the post-removal block against the pre-removal set and vice versa', () => {
    const removal = 2717857;
    expect(() => verifySealedBy(h(removal), signingSetAt(history, removal - 1))).toThrow(HistoryError);
    expect(() => verifySealedBy(h(removal - 1), signingSetAt(history, removal))).toThrow(HistoryError);
    const leaked = '0x3e83c05e02f4dba3ed4eb50e038f65d9d1d59cfb';
    expect(signingSetAt(history, removal - 1)).toContain(leaked);
    expect(signingSetAt(history, removal)).not.toContain(leaked);
    expect(sealSigners(h(removal + 2))).not.toContain(leaked);
  });

  it('reject an entry list that drops the removal (its activation header no longer fits)', () => {
    const dropped = history.slice(0, history.length - 1);
    expect(() => verifySealedBy(h(2717857), signingSetAt(dropped, 2717857))).toThrow(/differs from its signing set/);
  });

  it('reject a transition whose vote header is not the activation header’s parent', () => {
    expect(() => verifyTransition(history, 10, h(2717855), h(2717857))).toThrow(HistoryError);
  });
});

describe('history-leaf boundary vectors (S9)', () => {
  const history = productionHistory().slice(0, 2); // genesis + the addition voted at 96286
  const c = chainHashes(history);
  const r = 96286;

  it('commits genesis only below the recording height', () => {
    expect(committedIndexAt(history, r - 1)).toBe(0);
    expect(committedIndexAt(history, r)).toBe(1);
  });

  it('accepts (c_0, 0, h) and (c_1, 1, h ≥ r); rejects n = 1 below r and n = 0 at or above r', () => {
    const at = (h: number) => historyLeaf(c[committedIndexAt(history, h)], committedIndexAt(history, h), h);
    expect(at(r - 1)).toBe(historyLeaf(c[0], 0, r - 1));
    expect(at(r - 1)).not.toBe(historyLeaf(c[1], 1, r - 1));
    expect(at(r)).toBe(historyLeaf(c[1], 1, r));
    expect(at(r)).not.toBe(historyLeaf(c[0], 0, r));
    // The same history committed with n as a count is a different leaf.
    expect(historyLeaf(c[0], 1, r - 1)).not.toBe(at(r - 1));
  });
});

describe('SPEC.md genesis values', () => {
  it('equal production block 0', () => {
    const spec = readFileSync(join(__dirname, '../SPEC.md'), 'utf8');
    expect(spec).toContain(h(0).hash);
    for (const v of canonicalSet(decodeExtraData(h(0).extraData).validators)) expect(spec).toContain(v);
  });
});
