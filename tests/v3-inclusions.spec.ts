/**
 * Pack 2.3: ChainAnchorV3 primaries and supplements of 1 to 24 whole hours,
 * and S9 with E(s) discovered from Ethereum logs (SPEC.md §5.2). Pack 2.4:
 * the same with the signed environment, and its binding to the trust
 * configuration's (SPEC.md §4.0).
 *
 * The packs are the chain-API fixture pack (tests/fixtures/pack.json, a v5
 * registry) re-expressed as 2.3 with an owner-custody attestation and
 * re-signed by test keys; the Ethereum side is an in-memory EthereumClient
 * (anchors, V3 entries, logs with positions, finalized and latest views).
 * One test goes through the JSON-RPC client.
 */
import { createHash, generateKeyPairSync, sign, type KeyObject } from 'crypto';
import { createServer, Server } from 'http';
import { AddressInfo } from 'net';
import { mkdtempSync, readFileSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { concat, encodeBytes32String, keccak256 } from 'ethers';
import {
  BlockTag,
  EthLog,
  EthereumClient,
  JsonRpcEthereumClient,
  OnChainAnchor,
  V3PrimaryEntry,
  V3SupplementEntry,
  anchorInterface,
  anchorV3Interface,
  encodeGetAnchorResult,
} from '../src/anchors';
import { canonicalize } from '../src/canonical-json';
import { parseTrustConfig, TrustConfig } from '../src/trust-config';
import { SANDBOX_LABEL, verifyPack } from '../src/verify';
import { exitCode, main, render } from '../src/cli';
import { chainHashes, historyLeaf } from '../src/validator-history';
import type { AnchorRef, Environment, Hex, HistoryEntry, Inclusion23, MerklePath } from '../src/pack-types';

const fixture = (name: string) => JSON.parse(readFileSync(join(__dirname, 'fixtures', name), 'utf8'));
const base = fixture('pack.json');
const baseTrust = fixture('trust.json');
const onChain = (fixture('ethereum.json') as Array<{ onChain: OnChainAnchor }>)[0].onChain;

const DAY = 86_400;
const HOUR = 3600;
const P = onChain.periodStart; // the witness's UTC day
const T = 1_777_598_600; // the witness's block time: P + 1 h 23 min
const H = P + HOUR; // the witness's hour
const ROOT = onChain.merkleRoot; // witness leaf + history leaf at block 5
const CP = onChain.besuBlockNumber; // 5
const V2 = `0x${'a2'.repeat(20)}` as Hex;
const V3 = `0x${'a3'.repeat(20)}` as Hex;
const witnessProof: MerklePath = base.inclusions[0].witnessProof;
const historyProof: MerklePath = base.inclusions[0].historyProof;
const LEAF_FORMAT = encodeBytes32String('witnium-anchor-v2');
const ZERO = '0x' + '00'.repeat(32);
const chained = chainHashes(base.validatorHistory as HistoryEntry[]);
/** The complete history at block 5: the transition voted at block 3 is entry 1. */
const HISTORY = { head: chained[1], index: 1 };

// ───────────────────────────────────────────────────────────── signing

function keyPair(): { pub: string; priv: KeyObject } {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  return { pub: `0x${Buffer.from(spki.subarray(spki.length - 32)).toString('hex')}`, priv: privateKey };
}

const issuer = keyPair();
const attester = keyPair();
const signHex = (priv: KeyObject, text: string) => `0x${sign(null, Buffer.from(text), priv).toString('hex')}`;
const sha256 = (s: string) => createHash('sha256').update(s).digest('hex');

function signed(body: any, by = issuer): unknown {
  const canonical = canonicalize(body);
  return {
    ...body,
    issuer: { ...base.issuer, publicKey: by.pub, signature: signHex(by.priv, canonical), canonicalBytesSha256: sha256(canonical) },
  };
}

/** The fixture registry's owner key and deployment block, read by verifying the 2.0 fixture. */
let custody: { ownerKey: string; deploymentBlock: number };

function custodyAttestation() {
  const body = {
    kind: 'owner-custody',
    contractAddress: base.witness.contractAddress,
    ownerKey: `0x${custody.ownerKey}`,
    scheme: 'ed25519',
    custody: 'vendor-managed',
    validFromBlock: custody.deploymentBlock,
    validUntilBlock: null,
    issuedAt: '2026-11-01T00:00:00.000Z',
    attesterPubkey: attester.pub,
  };
  return { ...body, signature: signHex(attester.priv, canonicalize(body)) };
}

function pack23(inclusions: Inclusion23[], mutate: (body: any) => void = () => undefined, by = issuer): unknown {
  const { issuer: _issuer, ...rest } = base;
  const statement = `${rest.methodology.statement}\n\n(pack 2.3 test statement)`;
  const body: any = {
    ...JSON.parse(JSON.stringify(rest)),
    packVersion: '2.3',
    inclusions,
    ownerCustodyAttestation: custodyAttestation(),
    methodology: { statementVersion: '2.3', statementSha256: sha256(statement), statement },
  };
  mutate(body);
  return signed(body, by);
}

/** Pack 2.4: a 2.3 pack with `environment` and statement version 2.4. */
function pack24(
  environment: Environment,
  inclusions: Inclusion23[],
  mutate: (body: any) => void = () => undefined,
  by = issuer,
): unknown {
  return pack23(
    inclusions,
    (b) => {
      const statement = `${base.methodology.statement}\n\n(pack 2.4 ${environment} test statement)`;
      b.packVersion = '2.4';
      b.environment = environment;
      b.methodology = { statementVersion: '2.4', statementSha256: sha256(statement), statement };
      mutate(b);
    },
    by,
  );
}

function trust(anchors: Array<Record<string, unknown>>): TrustConfig {
  return parseTrustConfig({
    ...baseTrust,
    issuers: [{ publicKey: issuer.pub, role: 'current' }],
    identityAttesters: [{ publicKey: attester.pub, role: 'current' }],
    anchors,
  });
}

/** The sandbox world: its own issuer, Besu chain 2361 and ChainAnchorV3 on Sepolia. */
const SEPOLIA = 11_155_111;
const SANDBOX_BESU = 2361;
const sandboxIssuer = keyPair();

function sandboxTrust(anchors: Array<Record<string, unknown>>): TrustConfig {
  return parseTrustConfig({
    ...baseTrust,
    environment: 'sandbox',
    besu: { ...baseTrust.besu, chainId: SANDBOX_BESU },
    issuers: [{ publicKey: sandboxIssuer.pub, role: 'current' }],
    identityAttesters: [{ publicKey: attester.pub, role: 'current' }],
    anchors,
  });
}

const v2Trust = { chainId: 1, contract: V2, kind: 'chain-anchor-v2', historyFromAnchorId: 1, fromBlock: 100 };
const v3Trust = { chainId: 1, contract: V3, kind: 'chain-anchor-v3', historyFromAnchorId: null, fromBlock: 100 };
const v3Sepolia = { ...v3Trust, chainId: SEPOLIA };

const primary = (periodStart = P): AnchorRef => ({ kind: 'chain-anchor-v3', periodStart, entry: 'primary' });
const supplement = (i: number, periodStart = P): AnchorRef => ({
  kind: 'chain-anchor-v3',
  periodStart,
  entry: { supplementIndex: i },
});
const v2 = (anchorId: number) => ({ kind: 'chain-anchor-v2' as const, anchorId });

/** An inclusion; `priors` are the ChainAnchorV2 members of E(s) (V3 members need none). */
function inclusion(anchor: AnchorRef, priors: number[] = [], contract: Hex = V3): Inclusion23 {
  return {
    ethereumChainId: 1,
    anchorContract: contract,
    anchor,
    witnessProof,
    historyProof: anchor.kind === 'chain-anchor-v3' ? null : historyProof,
    priorHistoryProofs: priors.map((id) => ({ anchorContract: V2, anchor: v2(id), ...historyProof })),
  };
}

// ──────────────────────────────────────────────────────── fake Ethereum

interface Pos {
  block: number;
  txIndex?: number;
  logIndex?: number;
}

interface SupplementRef {
  refChainId: number;
  refContract: string;
  refAnchorId: number;
}

type History = { head: string; index: number };

const NO_REF: SupplementRef = { refChainId: 0, refContract: '0x' + '00'.repeat(20), refAnchorId: 0 };

class FakeEthereum implements EthereumClient {
  finalized = 10_000;
  /**
   * When set, the chain's finalized head moves to this block right after the
   * first primaryOf read: finality advancing in the middle of a verification.
   */
  finalizedAfterFirstPrimaryRead: number | null = null;
  maxLag = 3 * DAY;
  served: number;
  readonly v2 = new Map<string, Map<number, { a: OnChainAnchor; pos: Pos }>>();
  readonly primaries = new Map<string, { p: V3PrimaryEntry; history: History; pos: Pos }>();
  readonly supplements = new Map<string, Array<{ s: V3SupplementEntry; ref: SupplementRef; history: History; pos: Pos }>>();
  readonly logCalls: Array<{ address: string; fromBlock: number; toBlock: number }> = [];

  constructor(readonly id: number) {
    this.served = id;
  }

  addV2(contract: string, id: number, a: Partial<OnChainAnchor>, pos: Pos) {
    const m = this.v2.get(contract) ?? new Map();
    m.set(id, { a: { ...onChain, ...a }, pos });
    this.v2.set(contract, m);
  }

  addPrimary(contract: string, periodStart: number, p: Partial<V3PrimaryEntry>, pos: Pos, history: History = HISTORY) {
    const cp = p.cpNumber ?? CP;
    const periodEnd = p.periodEnd ?? periodStart + DAY;
    this.primaries.set(`${contract}:${periodStart}`, {
      p: {
        kind: 1,
        root: ROOT,
        cpHash: onChain.besuBlockHash,
        effCpHash: onChain.besuBlockHash,
        witnessCount: 1,
        cpNumber: cp,
        effCpNumber: cp,
        createdAt: periodEnd + HOUR,
        periodEnd,
        ...p,
      },
      history,
      pos,
    });
  }

  addSupplement(
    contract: string,
    periodStart: number,
    s: Partial<V3SupplementEntry>,
    pos: Pos,
    ref: SupplementRef = NO_REF,
    history: History = HISTORY,
  ) {
    const list = this.supplements.get(`${contract}:${periodStart}`) ?? [];
    list.push({
      s: {
        root: ROOT,
        cpHash: onChain.besuBlockHash,
        refRoot: ZERO,
        reasonHash: '0x' + '55'.repeat(32),
        witnessCount: 1,
        cpNumber: CP,
        createdAt: periodStart + 40 * DAY,
        refKind: 1,
        ...s,
      },
      ref,
      history,
      pos,
    });
    this.supplements.set(`${contract}:${periodStart}`, list);
  }

  /** State as of `tag`: an entry exists from its block on. */
  private visible(pos: Pos, tag: BlockTag) {
    if (tag === 'latest') return true;
    return pos.block <= (tag === 'finalized' ? this.finalized : tag);
  }

  chainId() {
    return Promise.resolve(this.served);
  }
  leafFormat() {
    return Promise.resolve('witnium-anchor-v2');
  }
  getAnchor(contract: string, id: number, tag: BlockTag) {
    const e = this.v2.get(contract)?.get(id);
    return Promise.resolve(e && this.visible(e.pos, tag) ? e.a : null);
  }
  finalizedBlockNumber() {
    return Promise.resolve(this.finalized);
  }
  blockTimestamp(n: number) {
    return Promise.resolve(1_700_000_000 + n * 12);
  }
  v3MaxLag() {
    return Promise.resolve(this.maxLag);
  }
  v3Primary(contract: string, periodStart: number, tag: BlockTag): Promise<V3PrimaryEntry> {
    const e = this.primaries.get(`${contract}:${periodStart}`);
    if (this.finalizedAfterFirstPrimaryRead !== null) {
      // Answer this read as of now, then let finality advance.
      const answer = e && this.visible(e.pos, tag) ? e.p : null;
      this.finalized = this.finalizedAfterFirstPrimaryRead;
      this.finalizedAfterFirstPrimaryRead = null;
      if (answer) return Promise.resolve(answer);
    }
    if (e && this.visible(e.pos, tag)) return Promise.resolve(e.p);
    return Promise.resolve({
      kind: 0,
      root: ZERO,
      cpHash: ZERO,
      effCpHash: ZERO,
      witnessCount: 0,
      cpNumber: 0,
      effCpNumber: 0,
      createdAt: 0,
      periodEnd: 0,
    });
  }
  v3Supplement(contract: string, periodStart: number, index: number, tag: BlockTag) {
    const e = (this.supplements.get(`${contract}:${periodStart}`) ?? [])[index];
    return Promise.resolve(e && this.visible(e.pos, tag) ? e.s : null);
  }

  /** Every event, as the chain would log it. */
  private allLogs(): Array<EthLog & { address: string }> {
    const out: Array<EthLog & { address: string }> = [];
    const at = (address: string, pos: Pos, ev: { topics: readonly string[]; data: string }) =>
      out.push({
        address,
        blockNumber: pos.block,
        transactionIndex: pos.txIndex ?? 0,
        logIndex: pos.logIndex ?? 0,
        topics: [...ev.topics].map((t) => t.toLowerCase()),
        data: ev.data,
      });
    for (const [contract, m] of this.v2) {
      for (const [id, { a, pos }] of m) {
        at(
          contract,
          pos,
          anchorInterface.encodeEventLog('AnchorCreated', [
            id,
            a.merkleRoot,
            a.besuBlockHash,
            a.besuBlockNumber,
            a.periodStart,
            a.periodEnd,
            a.witnessCount,
            a.createdAt,
            LEAF_FORMAT,
          ]),
        );
      }
    }
    for (const [key, { p, history, pos }] of this.primaries) {
      const [contract, period] = key.split(':');
      if (p.kind === 1) {
        at(
          contract,
          pos,
          anchorV3Interface.encodeEventLog('PrimaryAnchored', [
            Number(period),
            p.periodEnd,
            p.root,
            p.witnessCount,
            p.cpNumber,
            p.cpHash,
            history.index,
            history.head,
            LEAF_FORMAT,
          ]),
        );
      }
    }
    for (const [key, list] of this.supplements) {
      const [contract, period] = key.split(':');
      list.forEach(({ s, ref, history, pos }, i) =>
        at(
          contract,
          pos,
          anchorV3Interface.encodeEventLog('SupplementAnchored', [
            Number(period),
            i,
            s.root,
            s.witnessCount,
            s.cpNumber,
            s.cpHash,
            s.refKind,
            ref.refChainId,
            ref.refContract,
            ref.refAnchorId,
            s.refRoot,
            s.reasonHash,
            history.index,
            history.head,
            LEAF_FORMAT,
          ]),
        ),
      );
    }
    return out;
  }

  getLogs(filter: { address: string; topics: Array<string | string[] | null>; fromBlock: number; toBlock: number }) {
    this.logCalls.push({ address: filter.address, fromBlock: filter.fromBlock, toBlock: filter.toBlock });
    const t0 = filter.topics[0];
    const wanted = t0 === null ? null : Array.isArray(t0) ? t0 : [t0];
    return Promise.resolve(
      this.allLogs()
        .filter(
          (l) =>
            l.address === filter.address &&
            l.blockNumber >= filter.fromBlock &&
            l.blockNumber <= filter.toBlock &&
            (wanted === null || wanted.includes(l.topics[0])),
        )
        .map(({ address: _a, ...l }) => l),
    );
  }
}

const verify = (pack: unknown, t: TrustConfig, ...clients: FakeEthereum[]) =>
  verifyPack(pack, { trust: t, ethereum: new Map(clients.map((c) => [c.id, c as EthereumClient])) });

beforeAll(async () => {
  const eth = new FakeEthereum(1);
  eth.addV2(V2, 1, {}, { block: 150 });
  const r = await verify(signed((({ issuer: _i, ...b }) => b)(base)), trust([v2Trust]), eth);
  expect(r.reason).toBeNull();
  expect(r.witness!.besuBlockTime).toBe(T);
  custody = { ownerKey: r.witness!.registry.ownerKey as string, deploymentBlock: r.witness!.registry.deployedAt.block };
});

// ─────────────────────────────────────────────────────────────── tests

describe('pack 2.3: ChainAnchorV3 inclusions and E(s) from the logs', () => {
  it('verifies a ChainAnchorV3 primary; with no earlier history-bearing anchor the history is first committed by it', async () => {
    const eth = new FakeEthereum(1);
    eth.addPrimary(V3, P, {}, { block: 200 });
    const r = await verify(pack23([inclusion(primary())]), trust([v3Trust]), eth);
    expect(r.reason).toBeNull();
    expect(r.verdict).toBe('verified');
    const i = r.inclusions[0];
    expect(i.anchor).toEqual(primary());
    expect(i.anchorId).toBeNull();
    expect(i.kind).toBe('chain-anchor-v3');
    expect(i.lateAnchor).toBe(false);
    expect(i.validatorSet).toEqual({
      status: 'authenticated',
      detail: 'validator history first committed by this anchor',
      asOfEthereumTime: P + DAY + HOUR,
    });
    expect(r.provenUpperBound).toMatchObject({ anchor: primary(), anchorId: null, ethereumTime: P + DAY + HOUR });
    expect(r.ownerCustody).toEqual({ attestation: 'valid', custody: 'vendor-managed', attesterPublicKey: attester.pub });
  });

  it('S1, S3: a one-hour entry is the period, read from the contract, and lag counts from its end', async () => {
    const eth = new FakeEthereum(1);
    eth.addPrimary(V3, H, { periodEnd: H + HOUR, createdAt: H + HOUR + 900 }, { block: 200 });
    const r = await verify(pack23([inclusion(primary(H))]), trust([v3Trust]), eth);
    expect(r.reason).toBeNull();
    const i = r.inclusions[0];
    expect([i.periodStart, i.periodEnd]).toEqual([H, H + HOUR]);
    expect(i.lagSeconds).toBe(900);
    expect(i.corroborationWindowSeconds).toBe(H + HOUR + 900 - T);
    expect(i.lateAnchor).toBe(false);
    expect(i.notes.join()).not.toMatch(/not one UTC day/);

    const late = new FakeEthereum(1);
    late.addPrimary(V3, H, { periodEnd: H + HOUR, createdAt: H + HOUR + 3 * DAY + 1 }, { block: 200 });
    const rl = await verify(pack23([inclusion(primary(H))]), trust([v3Trust]), late);
    expect(rl.reason).toBeNull();
    expect(rl.inclusions[0].lateAnchor).toBe(true);
  });

  it('S1: a witness outside the entry’s stored period fails, even inside the UTC day', async () => {
    const eth = new FakeEthereum(1);
    eth.addPrimary(V3, P, { periodEnd: H }, { block: 200 }); // [00:00, 01:00); the witness is at 01:23
    const r = await verify(pack23([inclusion(primary())]), trust([v3Trust]), eth);
    expect(r.verdict).toBe('invalid');
    expect(r.reason).toMatch(/the witness block time .* is outside the anchored period/);
  });

  it('the schema takes hour-aligned starts only', async () => {
    const eth = new FakeEthereum(1);
    const r = await verify(pack23([inclusion(primary(H + 60))]), trust([v3Trust]), eth);
    expect(r.reason).toMatch(/pack-schema\.v2\.3/);
  });

  it('E(s) spans ChainAnchorV2 and V3 in log order; priors name its V2 members, and a missing, extra or reordered one fails', async () => {
    const eth = new FakeEthereum(1);
    eth.addV2(V2, 1, {}, { block: 150 });
    eth.addPrimary(V3, P - DAY, { createdAt: P }, { block: 155 });
    eth.addV2(V2, 2, { periodStart: P - DAY, periodEnd: P }, { block: 160, txIndex: 3 });
    eth.addPrimary(V3, P, {}, { block: 200 });
    const t = trust([v2Trust, v3Trust]);

    const ok = await verify(pack23([inclusion(primary(), [1, 2])]), t, eth);
    expect(ok.reason).toBeNull();
    expect(ok.inclusions[0].validatorSet).toMatchObject({
      status: 'authenticated',
      detail: `validator history corroborated by anchor 1 on ${V2}`,
      asOfEthereumTime: onChain.createdAt,
    });

    const missing = await verify(pack23([inclusion(primary(), [1])]), t, eth);
    expect(missing.verdict).toBe('invalid');
    expect(missing.reason).toMatch(/S9 needs the history leaves of all 2 earlier history-bearing ChainAnchorV2 anchors on chain 1, the pack has 1/);

    const reordered = await verify(pack23([inclusion(primary(), [2, 1])]), t, eth);
    expect(reordered.verdict).toBe('invalid');
    expect(reordered.reason).toMatch(/earlier history proof 0 is anchor 2 .* E\(s\) in log order have anchor 1/);

    const extra = await verify(pack23([inclusion(primary(), [1, 2, 2])]), t, eth);
    expect(extra.verdict).toBe('invalid');

    // A V2 anchor in the same block but a later transaction comes after the V3 primary.
    const late = new FakeEthereum(1);
    late.addV2(V2, 1, {}, { block: 150 });
    late.addPrimary(V3, P, {}, { block: 200, txIndex: 1 });
    late.addV2(V2, 2, { periodStart: P - DAY, periodEnd: P }, { block: 200, txIndex: 4 });
    const byPosition = await verify(pack23([inclusion(primary(), [1])]), t, late);
    expect(byPosition.reason).toBeNull();
  });

  it('a prior can only name a ChainAnchorV2 anchor (the schema refuses a V3 or v1 one)', async () => {
    const eth = new FakeEthereum(1);
    eth.addPrimary(V3, P, {}, { block: 200 });
    for (const anchor of [primary(P - DAY), { kind: 'chain-anchor-v1', anchorId: 1 }]) {
      const inc = inclusion(primary());
      inc.priorHistoryProofs = [{ anchorContract: V2, anchor: anchor as any, ...historyProof }];
      const r = await verify(pack23([inc]), trust([v2Trust, v3Trust]), eth);
      expect(r.reason).toMatch(/pack-schema\.v2\.3/);
    }
  });

  it('a ChainAnchorV2 inclusion in a 2.3 pack also takes E(s) from every history-bearing contract of the chain', async () => {
    const eth = new FakeEthereum(1);
    eth.addPrimary(V3, P - DAY, { createdAt: P }, { block: 120 });
    eth.addV2(V2, 1, {}, { block: 150 });
    const t = trust([v2Trust, v3Trust]);
    const r = await verify(pack23([inclusion(v2(1), [], V2)]), t, eth);
    expect(r.reason).toBeNull();
    expect(r.inclusions[0].anchorId).toBe(1);
    expect(r.inclusions[0].validatorSet).toMatchObject({
      detail: `validator history corroborated by the ChainAnchorV3 primary starting 2026-04-30T00:00Z on ${V3}`,
      asOfEthereumTime: 1_700_000_000 + 120 * 12,
    });

    const noProof = await verify(pack23([{ ...inclusion(v2(1), [], V2), historyProof: null }]), t, eth);
    expect(noProof.reason).toMatch(/the history-leaf proof is missing/);
  });

  it('S9: an earlier ChainAnchorV2 anchor whose history leaf is a truncated prefix fails', async () => {
    // At height 5 the complete prefix includes the transition voted at 3.
    const truncated = historyLeaf(chained[0], 0, CP);
    expect(truncated).not.toBe(historyLeaf(chained[1], 1, CP));
    const eth = new FakeEthereum(1);
    eth.addV2(V2, 1, { merkleRoot: truncated }, { block: 150 });
    eth.addPrimary(V3, P, {}, { block: 200 });
    const inc = inclusion(primary());
    inc.priorHistoryProofs = [{ anchorContract: V2, anchor: v2(1), siblings: [], positions: [] }];
    const r = await verify(pack23([inc]), trust([v2Trust, v3Trust]), eth);
    expect(r.verdict).toBe('invalid');
    expect(r.reason).toMatch(/anchor 1 on 0xa2a2.* history leaf that is not a complete prefix of the validator history \(S9\)/);
  });

  it('S9: the history of an earlier ChainAnchorV3 anchor is read from its event and must be the complete prefix', async () => {
    const eth = new FakeEthereum(1);
    eth.addPrimary(V3, P - DAY, { createdAt: P }, { block: 150 }, { head: chained[0], index: 0 });
    eth.addPrimary(V3, P, {}, { block: 200 });
    const r = await verify(pack23([inclusion(primary())]), trust([v3Trust]), eth);
    expect(r.verdict).toBe('invalid');
    expect(r.reason).toMatch(
      /the ChainAnchorV3 primary starting 2026-04-30T00:00Z on 0xa3a3.* committed a validator history that is not a complete prefix of the validator history \(S9\)/,
    );

    const good = new FakeEthereum(1);
    good.addPrimary(V3, P - DAY, { createdAt: P }, { block: 150 });
    good.addPrimary(V3, P, {}, { block: 200 });
    const ok = await verify(pack23([inclusion(primary())]), trust([v3Trust]), good);
    expect(ok.reason).toBeNull();
    expect(ok.inclusions[0].validatorSet).toMatchObject({
      detail: `validator history corroborated by the ChainAnchorV3 primary starting 2026-04-30T00:00Z on ${V3}`,
    });
  });

  it('S9: the inclusion’s own history is its event’s, which the pack’s history must equal; a history-leaf proof is refused', async () => {
    for (const history of [
      { head: chained[0], index: 0 },
      { head: chained[1], index: 0 },
      { head: chained[0], index: 1 },
    ]) {
      const eth = new FakeEthereum(1);
      eth.addPrimary(V3, P, {}, { block: 200 }, history);
      const r = await verify(pack23([inclusion(primary())]), trust([v3Trust]), eth);
      expect(r.verdict).toBe('invalid');
      expect(r.reason).toMatch(/the validator history does not match the history the anchor's event commits \(S9\)/);
    }

    const eth = new FakeEthereum(1);
    eth.addPrimary(V3, P, {}, { block: 200 });
    const withProof = await verify(pack23([{ ...inclusion(primary()), historyProof }]), trust([v3Trust]), eth);
    expect(withProof.reason).toMatch(/history is read from its event, but the pack supplies a history-leaf proof/);
  });

  it('a supplement is self-dated and labeled late; the earliest inclusion stays the upper bound (S2, S3, S8)', async () => {
    const eth = new FakeEthereum(1);
    eth.addPrimary(V3, P, {}, { block: 200 });
    eth.addSupplement(V3, P, { refKind: 2, refRoot: ROOT }, { block: 900 });
    const r = await verify(pack23([inclusion(supplement(0)), inclusion(primary())]), trust([v3Trust]), eth);
    expect(r.reason).toBeNull();
    const [sup, prim] = r.inclusions;
    expect(sup.supplementRefKind).toBe('V3_PRIMARY');
    expect(sup.lateAnchor).toBe(true);
    expect(sup.lagSeconds).toBe(39 * DAY);
    expect(sup.notes.join()).toMatch(/self-dated/);
    expect(sup.validatorSet).toMatchObject({
      detail: `validator history corroborated by the ChainAnchorV3 primary starting 2026-05-01T00:00Z on ${V3}`,
    });
    // A V3 prior's time is its block's (V3 events carry no createdAt).
    expect(sup.validatorSet).toMatchObject({ asOfEthereumTime: 1_700_000_000 + 200 * 12 });
    expect(prim.lateAnchor).toBe(false);
    expect(r.provenUpperBound).toMatchObject({ anchor: primary() });
    expect(r.earliestAuthenticated).toBeNull();
  });

  it('a V3 supplement covers its entry’s stored period; a legacy one its UTC day', async () => {
    const eth = new FakeEthereum(1);
    eth.addPrimary(V3, H, { periodEnd: H + 2 * HOUR }, { block: 200 });
    eth.addSupplement(V3, H, { refKind: 2, refRoot: ROOT, createdAt: H + 5 * HOUR }, { block: 900 });
    const r = await verify(pack23([inclusion(supplement(0, H))]), trust([v3Trust]), eth);
    expect(r.reason).toBeNull();
    expect([r.inclusions[0].periodStart, r.inclusions[0].periodEnd]).toEqual([H, H + 2 * HOUR]);
    expect(r.inclusions[0].lagSeconds).toBe(3 * HOUR);

    const legacy = new FakeEthereum(1);
    legacy.addSupplement(V3, P, { refKind: 1 }, { block: 900 });
    const rl = await verify(pack23([inclusion(supplement(0))]), trust([v3Trust]), legacy);
    expect(rl.reason).toBeNull();
    expect([rl.inclusions[0].periodStart, rl.inclusions[0].periodEnd]).toEqual([P, P + DAY]);
  });

  it('reports a corrected checkpoint and uses the anchored one for the history', async () => {
    const eth = new FakeEthereum(1);
    eth.addPrimary(V3, P, { effCpNumber: 9, effCpHash: '0x' + '99'.repeat(32) }, { block: 200 });
    const r = await verify(pack23([inclusion(primary())]), trust([v3Trust]), eth);
    expect(r.reason).toBeNull();
    expect(r.inclusions[0].besuCheckpoint).toBe(CP);
    expect(r.inclusions[0].notes.join()).toMatch(/checkpoint corrected: the period's effective checkpoint is block 9/);
  });

  it('refuses a gap, an absent entry, a ref of the wrong kind, and a contract whose logs do not show the entry', async () => {
    const eth = new FakeEthereum(1);
    eth.addPrimary(V3, P, { kind: 2, root: ZERO, cpNumber: 0, effCpNumber: 0 }, { block: 200 });
    const gap = await verify(pack23([inclusion(primary())]), trust([v3Trust]), eth);
    expect(gap.reason).toMatch(/the period is a gap; a gap anchors nothing/);

    const none = await verify(pack23([inclusion(primary(P - DAY))]), trust([v3Trust]), new FakeEthereum(1));
    expect(none.reason).toMatch(/no primary entry/);
    const noSupp = await verify(pack23([inclusion(supplement(0))]), trust([v3Trust]), eth);
    expect(noSupp.reason).toMatch(/there is no such supplement/);

    const wrongKind = await verify(pack23([inclusion(v2(1))]), trust([v3Trust]), new FakeEthereum(1));
    expect(wrongKind.reason).toMatch(/lists the contract as chain-anchor-v3, the pack names a chain-anchor-v2 entry/);

    const hidden = new FakeEthereum(1);
    hidden.addPrimary(V3, P, {}, { block: 50 }); // before the trusted fromBlock
    const notFound = await verify(pack23([inclusion(primary())]), trust([v3Trust]), hidden);
    expect(notFound.reason).toMatch(/its event is not among the logs of the trusted anchor contracts from their fromBlock/);
  });

  it('is inconclusive while the entry is not finalized', async () => {
    const eth = new FakeEthereum(1);
    eth.addPrimary(V3, P, {}, { block: 20_000 }); // after the finalized block 10,000
    eth.addSupplement(V3, P, {}, { block: 20_100 });
    for (const ref of [primary(), supplement(0)]) {
      const r = await verify(pack23([inclusion(ref)]), trust([v3Trust]), eth);
      expect(r.verdict).toBe('inconclusive');
      expect(r.reason).toMatch(/not finalized yet/);
    }
  });

  it('never compares anchors across Ethereum chains', async () => {
    const eth1 = new FakeEthereum(1);
    eth1.addPrimary(V3, P, {}, { block: 200 });
    const eth2 = new FakeEthereum(2);
    eth2.addPrimary(V3, P - DAY, {}, { block: 100 }); // lower block number, other chain
    const t = trust([v3Trust, { ...v3Trust, chainId: 2 }]);
    const r = await verify(pack23([inclusion(primary())]), t, eth1, eth2);
    expect(r.reason).toBeNull();
    expect(eth2.logCalls).toEqual([]);
  });

  it('discovers logs in LOG_RANGE windows from fromBlock to the finalized block, once per chain', async () => {
    const eth = new FakeEthereum(1);
    eth.finalized = 25_100;
    eth.addPrimary(V3, P, {}, { block: 25_000 });
    eth.addSupplement(V3, P, {}, { block: 25_050 });
    const r = await verify(pack23([inclusion(primary()), inclusion(supplement(0))]), trust([v3Trust]), eth);
    expect(r.reason).toBeNull();
    expect(eth.logCalls).toEqual([
      { address: V3, fromBlock: 100, toBlock: 10_099 },
      { address: V3, fromBlock: 10_100, toBlock: 20_099 },
      { address: V3, fromBlock: 20_100, toBlock: 25_100 },
    ]);
  });

  it('versions: 2.1 is refused, the 2.3 schema refuses an anchorId inclusion, and 2.0 or 2.2 cannot name ChainAnchorV3', async () => {
    const eth = new FakeEthereum(1);
    eth.addPrimary(V3, P, {}, { block: 200 });
    const v21 = pack23([inclusion(primary())], (b) => {
      b.packVersion = '2.1';
      b.methodology.statementVersion = '2.1';
      delete b.ownerCustodyAttestation;
    });
    expect((await verify(v21, trust([v3Trust]), eth)).reason).toMatch(/pack 2\.1 is not accepted: it was never issued/);

    const old = pack23([inclusion(primary())], (b) => {
      b.inclusions = [{ ...b.inclusions[0], anchorId: 1 }];
      delete b.inclusions[0].anchor;
    });
    expect((await verify(old, trust([v3Trust]), eth)).reason).toMatch(/pack-schema\.v2\.3/);

    const wrongMethodology = pack23([inclusion(primary())], (b) => (b.methodology.statementVersion = '2.2'));
    expect((await verify(wrongMethodology, trust([v3Trust]), eth)).reason).toMatch(/pack-schema\.v2\.3/);

    const { issuer: _issuer, ...body20 } = JSON.parse(JSON.stringify(base));
    body20.inclusions[0].anchorContract = V3;
    const r20 = await verify(signed(body20), trust([v3Trust]), eth);
    expect(r20.reason).toMatch(/ChainAnchorV3 inclusions need pack 2\.3/);
    const r22 = await verify(
      signed({ ...body20, packVersion: '2.2', ownerCustodyAttestation: custodyAttestation(), methodology: { ...body20.methodology, statementVersion: '2.2' } }),
      trust([v3Trust]),
      eth,
    );
    expect(r22.reason).toMatch(/ChainAnchorV3 inclusions need pack 2\.3/);
  });

  it('owner custody in 2.3 is checked as in 2.2: a v5 registry needs its attestation', async () => {
    const eth = new FakeEthereum(1);
    eth.addPrimary(V3, P, {}, { block: 200 });
    const r = await verify(pack23([inclusion(primary())], (b) => (b.ownerCustodyAttestation = null)), trust([v3Trust]), eth);
    expect(r.verdict).toBe('invalid');
    expect(r.reason).toMatch(/must carry its owner-custody attestation/);
  });

  it('identity in 2.3 follows SPEC.md §8: null is "not included", an array is checked, neither affects the verdict', async () => {
    const eth = new FakeEthereum(1);
    eth.addPrimary(V3, P, {}, { block: 200 });
    const t = trust([v3Trust]);
    const without = await verify(pack23([inclusion(primary())], (b) => (b.identityAttestations = null)), t, eth);
    expect(without.reason).toBeNull();
    expect(without.verdict).toBe('verified');
    expect(without.identity).toEqual({ included: false });
    const withIdentity = await verify(pack23([inclusion(primary())]), t, eth);
    expect(withIdentity.verdict).toBe('verified');
    expect(withIdentity.identity).toMatchObject({ included: true });
    const missingField = await verify(pack23([inclusion(primary())], (b) => delete b.identityAttestations), t, eth);
    expect(missingField.reason).toMatch(/pack-schema\.v2\.3/);
    expect(missingField.identity).toBeNull();
  });

  it('a 2.0 pack still verifies when the chain has other history-bearing contracts, with a note', async () => {
    const eth = new FakeEthereum(1);
    eth.addV2(V2, 1, {}, { block: 150 });
    const r = await verifyPack(base, {
      trust: parseTrustConfig({ ...baseTrust, anchors: [v2Trust, v3Trust] }),
      ethereum: new Map([[1, eth as EthereumClient]]),
    });
    expect(r.reason).toBeNull();
    expect(r.inclusions[0].anchor).toEqual(v2(1));
    expect(r.inclusions[0].notes.join()).toMatch(/pack 2\.0: S9 was checked against this contract’s earlier anchors only.*which a pack 2\.3 also checks/);
    expect(eth.logCalls).toEqual([]);
  });
});

describe('pack 2.3: legacy supplements, snapshots and ordering', () => {
  const LEGACY = `0x${'a1'.repeat(20)}` as Hex;
  const legacyTrust = { chainId: 1, contract: LEGACY, kind: 'chain-anchor-v2', historyFromAnchorId: null, fromBlock: null };
  const legacyRoot = '0x' + '44'.repeat(32);
  const legacyRef: SupplementRef = { refChainId: 1, refContract: LEGACY, refAnchorId: 7 };

  function legacySetup(opts: { legacyCp?: number; cpHash?: string; legacy?: boolean } = {}) {
    const eth = new FakeEthereum(1);
    if (opts.legacy !== false) {
      eth.addV2(LEGACY, 7, { merkleRoot: legacyRoot, besuBlockNumber: opts.legacyCp ?? 3 }, { block: 50 });
    }
    eth.addSupplement(
      V3,
      P,
      { refKind: 0, refRoot: legacyRoot, ...(opts.cpHash ? { cpHash: opts.cpHash } : {}) },
      { block: 900 },
      legacyRef,
    );
    return eth;
  }

  it('checks a LEGACY_ANCHOR supplement’s reference: exists, same period and root, checkpoint not above (S6)', async () => {
    const t = trust([v3Trust, legacyTrust]);
    const ok = await verify(pack23([inclusion(supplement(0))]), t, legacySetup());
    expect(ok.reason).toBeNull();
    expect(ok.inclusions[0].supplementRefKind).toBe('LEGACY_ANCHOR');
    expect(ok.inclusions[0].notes.join()).toMatch(/LEGACY_ANCHOR: supplements anchor 7 on 0xa1a1.*checked/);

    const missing = await verify(pack23([inclusion(supplement(0))]), t, legacySetup({ legacy: false }));
    expect(missing.reason).toMatch(/its legacy reference, anchor 7 on 0xa1a1.*: anchor 7 does not exist/);

    const above = await verify(pack23([inclusion(supplement(0))]), t, legacySetup({ legacyCp: 99 }));
    expect(above.reason).toMatch(/has checkpoint 99, above the supplement's 5 \(S6\)/);

    const untrusted = await verify(pack23([inclusion(supplement(0))]), trust([v3Trust]), legacySetup());
    expect(untrusted.reason).toMatch(/not a trusted legacy anchor contract/);

    const wrongHash = await verify(pack23([inclusion(supplement(0))]), t, legacySetup({ cpHash: '0x' + '77'.repeat(32) }));
    expect(wrongHash.reason).toMatch(/the supplement's checkpoint block 5 is 0x.*, the supplement anchored 0x7777/);
  });

  it('a legacy supplement’s checkpoint header must be in the pack', async () => {
    // A supplement at checkpoint 6: the pack's evidence has no block 6.
    const witnessLeaf = historyProof.siblings[0];
    const l6 = historyLeaf(chained[1], 1, 6) as Hex;
    const [lo, hi] = witnessLeaf < l6 ? [witnessLeaf, l6] : [l6, witnessLeaf];
    const root6 = keccak256(concat(['0x01', lo, hi]));
    const eth = new FakeEthereum(1);
    eth.addSupplement(V3, P, { refKind: 1, root: root6, cpNumber: 6 }, { block: 900 });
    const inc = inclusion(supplement(0));
    inc.witnessProof = { siblings: [l6], positions: [witnessLeaf < l6] };
    const r = await verify(pack23([inc]), trust([v3Trust]), eth);
    expect(r.verdict).toBe('invalid');
    expect(r.reason).toMatch(/lacks block 6/);
    // LEGACY_ABSENT at the pack's own checkpoint verifies.
    const ok = new FakeEthereum(1);
    ok.addSupplement(V3, P, { refKind: 1 }, { block: 900 });
    const r2 = await verify(pack23([inclusion(supplement(0))]), trust([v3Trust]), ok);
    expect(r2.reason).toBeNull();
    expect(r2.inclusions[0].notes.join()).toMatch(/LEGACY_ABSENT/);
  });

  it('reads every inclusion of a chain at one finalized block: an entry finalized meanwhile is inconclusive, not invalid', async () => {
    const eth = new FakeEthereum(1);
    eth.addPrimary(V3, P, {}, { block: 200 });
    eth.addSupplement(V3, P, { refKind: 2, refRoot: ROOT }, { block: 20_000 });
    // Finality moves past the supplement after the primary was read; the
    // logs were already discovered at 10,000. Read at the moving 'finalized'
    // tag, the supplement would exist without its event (a false invalid).
    eth.finalizedAfterFirstPrimaryRead = 30_000;
    const r = await verify(pack23([inclusion(primary()), inclusion(supplement(0))]), trust([v3Trust]), eth);
    expect(r.verdict).toBe('inconclusive');
    expect(r.reason).toMatch(/supplement 0 .*: not finalized yet/);
  });

  it('pack 2.0: equal-time inclusions still resolve to the lower anchor id, whatever their order', async () => {
    const eth = new FakeEthereum(1);
    eth.addV2(V2, 1, {}, { block: 150 });
    eth.addV2(V2, 2, {}, { block: 150, txIndex: 1 });
    const { issuer: _issuer, ...body } = JSON.parse(JSON.stringify(base));
    const inc1 = body.inclusions[0];
    const inc2 = { ...inc1, anchorId: 2, priorHistoryProofs: [{ anchorId: 1, ...historyProof }] };
    body.inclusions = [inc2, inc1];
    const r = await verify(signed(body), trust([v2Trust]), eth);
    expect(r.reason).toBeNull();
    expect(r.provenUpperBound).toEqual({
      ethereumTime: onChain.createdAt,
      ethereumChainId: 1,
      anchorContract: V2,
      anchorId: 1,
    });
  });
});

describe('pack 2.4: the signed environment and its binding (SPEC.md §4.0)', () => {
  const sepolia = (ref: AnchorRef = primary()): Inclusion23 => ({ ...inclusion(ref), ethereumChainId: SEPOLIA });
  const sandboxPack = (mutate: (body: any) => void = () => undefined) =>
    pack24('sandbox', [sepolia()], (b) => ((b.witness.besuChainId = SANDBOX_BESU), mutate(b)), sandboxIssuer);
  const sepoliaChain = () => {
    const eth = new FakeEthereum(SEPOLIA);
    eth.addPrimary(V3, P, {}, { block: 200 });
    return eth;
  };
  const mainnet = () => {
    const eth = new FakeEthereum(1);
    eth.addPrimary(V3, P, {}, { block: 200 });
    eth.addV2(V2, 1, {}, { block: 150 });
    return eth;
  };
  /** The production packs: 2.0 and 2.2 on a ChainAnchorV2, 2.3 on a ChainAnchorV3. */
  const productionPacks = (): Array<[string, unknown]> => {
    const { issuer: _issuer, ...body20 } = JSON.parse(JSON.stringify(base));
    body20.inclusions[0].anchorContract = V2;
    return [
      ['2.0', signed(body20)],
      [
        '2.2',
        signed({
          ...body20,
          packVersion: '2.2',
          ownerCustodyAttestation: custodyAttestation(),
          methodology: { ...body20.methodology, statementVersion: '2.2' },
        }),
      ],
      ['2.3', pack23([inclusion(primary(), [1])])],
    ];
  };

  it('a sandbox pack verifies under a sandbox trust configuration, labeled sandbox (exit 4)', async () => {
    const r = await verify(sandboxPack(), sandboxTrust([v3Sepolia]), sepoliaChain());
    expect(r.reason).toBeNull();
    expect(r.verdict).toBe('verified');
    expect(r.environment).toBe('sandbox');
    expect(r.inclusions[0]).toMatchObject({ ethereumChainId: SEPOLIA, network: 'Sepolia' });
    expect(r.residualTrust[0]).toBe(SANDBOX_LABEL);
    expect(r.residualTrust[1]).toMatch(/^The Witnium sandbox's single validator, operated by Witnium/);
    expect(r.residualTrust.join('\n')).not.toMatch(/honest two-thirds/);
    expect(exitCode(r)).toBe(4);
    const text = render(r);
    expect(text.split('\n')[0]).toBe('verdict: VERIFIED (SANDBOX: test evidence, no evidentiary value)');
    expect(text).toMatch(/\(chain-anchor-v3\) on Sepolia \(chain 11155111\) 0xa3a3/);
  });

  it('a sandbox pack under production trust: invalid at the binding, environment null; without the binding, invalid at the issuer, then the Besu chain', async () => {
    const r = await verify(sandboxPack(), trust([v3Sepolia]), sepoliaChain());
    expect(r.verdict).toBe('invalid');
    expect(r.environment).toBeNull();
    expect(r.reason).toBe(
      "the pack claims to be Witnium SANDBOX evidence (test evidence, no evidentiary value); this trust configuration is production's",
    );
    expect(exitCode(r)).toBe(1);

    // The binding removed (the production configuration relabeled): the
    // issuer key still refuses it, and with that key added, the Besu chain.
    const relabeled = { ...trust([v3Sepolia]), environment: 'sandbox' as const };
    const byIssuer = await verify(sandboxPack(), relabeled, sepoliaChain());
    expect(byIssuer.reason).toMatch(/issuer key 0x[0-9a-f]{64} is not in the trust configuration/);
    expect(byIssuer.environment).toBeNull();
    const withKey = { ...relabeled, issuers: [...relabeled.issuers, { publicKey: sandboxIssuer.pub, role: 'current' as const }] };
    const byChain = await verify(sandboxPack(), withKey, sepoliaChain());
    expect(byChain.reason).toBe('the pack is for Besu chain 2361, the trust configuration pins 2360');
  });

  it('packs 2.0, 2.2 and 2.3 are live evidence: verified under production trust (exit 0), invalid under sandbox trust', async () => {
    for (const [version, pack] of productionPacks()) {
      const r = await verify(pack, trust([v2Trust, v3Trust]), mainnet());
      expect([version, r.reason]).toEqual([version, null]);
      expect(r.environment).toBe('live');
      expect(r.inclusions[0].network).toBe('Ethereum mainnet');
      expect(r.residualTrust[0]).toMatch(/^An honest two-thirds/);
      expect(exitCode(r)).toBe(0);
      expect(render(r).split('\n')[0]).toBe('verdict: VERIFIED');

      const s = await verify(pack, sandboxTrust([v2Trust, v3Trust]), mainnet());
      expect(s.verdict).toBe('invalid');
      expect(s.environment).toBeNull();
      expect(s.reason).toBe(`pack ${version} is production evidence; this trust configuration is for the Witnium sandbox`);
    }
  });

  it('a 2.4 live pack verifies under production trust (exit 0) and is refused by sandbox trust', async () => {
    const pack = pack24('live', [inclusion(primary())]);
    const r = await verify(pack, trust([v3Trust]), mainnet());
    expect(r.reason).toBeNull();
    expect(r.environment).toBe('live');
    expect(exitCode(r)).toBe(0);
    const s = await verify(pack, sandboxTrust([v3Trust]), mainnet());
    expect(s.environment).toBeNull();
    expect(s.reason).toBe(
      'the pack claims to be production evidence (environment live); this trust configuration is for the Witnium sandbox',
    );
  });

  it('environment changed after signing: refused under the production and sandbox configurations', async () => {
    const flip = (pack: unknown, to: Environment) => ({ ...(pack as object), environment: to });
    const liveToSandbox = flip(pack24('live', [inclusion(primary())]), 'sandbox');
    const r1 = await verify(liveToSandbox, trust([v3Trust]), mainnet());
    expect(r1.reason).toMatch(/the pack claims to be Witnium SANDBOX evidence/);
    const r2 = await verify(liveToSandbox, sandboxTrust([v3Trust]), mainnet());
    expect(r2.reason).toMatch(/issuer key .* is not in the trust configuration/);
    const sandboxToLive = flip(sandboxPack(), 'live');
    const r3 = await verify(sandboxToLive, trust([v3Sepolia]), sepoliaChain());
    expect(r3.reason).toMatch(/issuer key .* is not in the trust configuration/);
    const r4 = await verify(sandboxToLive, sandboxTrust([v3Sepolia]), sepoliaChain());
    expect(r4.reason).toMatch(/the pack claims to be production evidence/);
    for (const r of [r1, r2, r3, r4]) expect([r.verdict, r.environment]).toEqual(['invalid', null]);
  });

  it('the issuer signature covers environment (a configuration that shares one issuer key between environments)', async () => {
    // Real configurations never share an issuer; this one does, so only the signature can tell.
    const shared = { ...trust([v3Trust]), environment: 'sandbox' as const };
    const { issuer: signedBy, ...body } = pack24('live', [inclusion(primary())]) as any;
    const flipped = { ...body, environment: 'sandbox' };
    const sameDigest = await verify({ ...flipped, issuer: signedBy }, shared, mainnet());
    expect(sameDigest.reason).toBe('issuer.canonicalBytesSha256 does not match the pack body');
    const redigested = { ...flipped, issuer: { ...signedBy, canonicalBytesSha256: sha256(canonicalize(flipped)) } };
    const r = await verify(redigested, shared, mainnet());
    expect(r.reason).toBe('the issuer signature does not verify');
    expect(r.environment).toBeNull();
  });

  it('the 2.4 schema requires environment, live or sandbox, and statement version 2.4', async () => {
    const cases: Array<[string, (b: any) => void]> = [
      ['no environment', (b) => delete b.environment],
      ['an unknown environment', (b) => (b.environment = 'production')],
      ['statement version 2.3', (b) => (b.methodology.statementVersion = '2.3')],
      ['an anchorId inclusion', (b) => ((b.inclusions = [{ ...b.inclusions[0], anchorId: 1 }]), delete b.inclusions[0].anchor)],
    ];
    for (const [why, mutate] of cases) {
      const r = await verify(pack24('live', [inclusion(primary())], mutate), trust([v3Trust]), mainnet());
      expect([why, r.verdict, r.environment]).toEqual([why, 'invalid', null]);
      expect(r.reason).toMatch(/^pack does not match pack-schema\.v2\.4: /);
    }
    // A 2.3 pack cannot carry environment.
    const r23 = await verify(pack23([inclusion(primary())], (b) => (b.environment = 'live')), trust([v3Trust]), mainnet());
    expect(r23.reason).toMatch(/^pack does not match pack-schema\.v2\.3: .*additional properties/);
  });
});

describe('pack 2.4: every pack 2.3 branch applies', () => {
  it('ChainAnchorV3 and ChainAnchorV2 inclusions by reference, E(s) from the logs, the 2.3 result shape', async () => {
    const eth = new FakeEthereum(1);
    eth.addV2(V2, 1, {}, { block: 150 });
    eth.addPrimary(V3, P, {}, { block: 200 });
    const t = trust([v2Trust, v3Trust]);
    const r = await verify(pack24('live', [inclusion(primary(), [1]), inclusion(v2(1), [], V2)]), t, eth);
    expect(r.reason).toBeNull();
    expect(r.inclusions.map((i) => i.anchor)).toEqual([primary(), v2(1)]);
    expect(r.inclusions[0].anchorId).toBeNull();
    // The 2.3 shape names the entry; the V2 anchor (earlier) is the upper bound.
    expect(r.provenUpperBound).toEqual({
      ethereumTime: onChain.createdAt,
      ethereumChainId: 1,
      anchorContract: V2,
      anchorId: 1,
      anchor: v2(1),
    });
    const missingPrior = await verify(pack24('live', [inclusion(primary())]), t, eth);
    expect(missingPrior.reason).toMatch(/S9 needs the history leaves of all 1 earlier history-bearing ChainAnchorV2 anchors/);
  });

  it('a repeated entry is refused by its reference', async () => {
    const eth = new FakeEthereum(1);
    eth.addPrimary(V3, P, {}, { block: 200 });
    const r = await verify(pack24('live', [inclusion(primary()), inclusion(primary())]), trust([v3Trust]), eth);
    expect(r.reason).toBe(`inclusion 1:${V3}:v3:${P}:primary appears twice`);
  });

  it('equal-time inclusions resolve by chain, contract and entry, whatever their order', async () => {
    const eth = new FakeEthereum(1);
    eth.addPrimary(V3, P, {}, { block: 200 });
    eth.addSupplement(V3, P, { refKind: 2, refRoot: ROOT, createdAt: P + DAY + HOUR }, { block: 900 });
    const r = await verify(pack24('live', [inclusion(supplement(0)), inclusion(primary())]), trust([v3Trust]), eth);
    expect(r.reason).toBeNull();
    expect(r.inclusions.map((i) => i.ethereumTime)).toEqual([P + DAY + HOUR, P + DAY + HOUR]);
    expect(r.provenUpperBound).toMatchObject({ anchor: primary() });
  });

  it('a legacy supplement is checked after the inclusions, with its checkpoint header', async () => {
    const eth = new FakeEthereum(1);
    eth.addSupplement(V3, P, { refKind: 1 }, { block: 900 });
    const r = await verify(pack24('live', [inclusion(supplement(0))]), trust([v3Trust]), eth);
    expect(r.reason).toBeNull();
    expect(r.inclusions[0].notes.join()).toMatch(/LEGACY_ABSENT/);
  });
});

describe('pack 2.3 through the JSON-RPC client', () => {
  let server: Server;
  let url: string;
  let served = 1;
  const methods: string[] = [];
  const primaryLog = anchorV3Interface.encodeEventLog('PrimaryAnchored', [
    H,
    H + HOUR,
    ROOT,
    1,
    CP,
    onChain.besuBlockHash,
    HISTORY.index,
    HISTORY.head,
    LEAF_FORMAT,
  ]);

  beforeAll(async () => {
    server = createServer((req, res) => {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        const msg = JSON.parse(body) as { id: number; method: string; params: any[] };
        methods.push(msg.method);
        let result: unknown;
        if (msg.method === 'eth_chainId') result = '0x' + served.toString(16);
        else if (msg.method === 'eth_getBlockByNumber') {
          result = msg.params[0] === 'finalized' ? { number: '0x3e8', timestamp: '0x1' } : null;
        } else if (msg.method === 'eth_getLogs') {
          const f = msg.params[0] as { fromBlock: string; toBlock: string; topics: unknown[] };
          expect(f.topics).toEqual([[primaryLog.topics[0], anchorV3Interface.getEvent('SupplementAnchored')!.topicHash]]);
          result = [
            {
              address: V3,
              blockNumber: '0xc8',
              transactionIndex: '0x0',
              logIndex: '0x0',
              removed: false,
              topics: primaryLog.topics,
              data: primaryLog.data,
            },
          ];
        } else if (msg.method === 'eth_call') {
          const data = msg.params[0].data as string;
          const fn = anchorV3Interface.parseTransaction({ data }) ?? anchorInterface.parseTransaction({ data });
          if (fn!.name === 'leafFormat') {
            result = anchorInterface.encodeFunctionResult('leafFormat', [LEAF_FORMAT]);
          } else if (fn!.name === 'MAX_LAG') {
            result = anchorV3Interface.encodeFunctionResult('MAX_LAG', [3 * DAY]);
          } else if (fn!.name === 'primaryOf') {
            result = anchorV3Interface.encodeFunctionResult('primaryOf', [
              [ROOT, onChain.besuBlockHash, onChain.besuBlockHash, 1, CP, CP, H + HOUR + 900, H + HOUR, 1],
            ]);
          } else {
            result = encodeGetAnchorResult(null);
          }
        }
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result }));
      });
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
    url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });
  afterAll(() => new Promise<void>((r) => server.close(() => r())));

  it('verifies a one-hour ChainAnchorV3 primary with eth_getLogs, eth_getBlockByNumber and the V3 views', async () => {
    const r = await verifyPack(pack23([inclusion(primary(H))]), {
      trust: trust([v3Trust]),
      ethereum: new Map([[1, new JsonRpcEthereumClient(url)]]),
    });
    expect(r.reason).toBeNull();
    expect(r.verdict).toBe('verified');
    expect([r.inclusions[0].periodStart, r.inclusions[0].periodEnd]).toEqual([H, H + HOUR]);
    expect(methods).toEqual(expect.arrayContaining(['eth_getLogs', 'eth_getBlockByNumber', 'eth_call']));
  });

  describe('CLI', () => {
    const dir = mkdtempSync(join(tmpdir(), 'witnium-chain-verify-v24-'));
    const write = (name: string, value: unknown) => {
      const file = join(dir, name);
      writeFileSync(file, JSON.stringify(value));
      return file;
    };
    let out = '';
    beforeEach(() => {
      out = '';
      vi.spyOn(process.stdout, 'write').mockImplementation((t) => ((out += String(t)), true));
    });
    afterEach(() => {
      vi.restoreAllMocks();
      served = 1;
    });

    it('exits 4 for verified sandbox evidence, with the SANDBOX verdict line', async () => {
      served = SEPOLIA;
      const pack = pack24(
        'sandbox',
        [{ ...inclusion(primary(H)), ethereumChainId: SEPOLIA }],
        (b) => (b.witness.besuChainId = SANDBOX_BESU),
        sandboxIssuer,
      );
      const code = await main([
        '--pack', write('sandbox.json', pack),
        '--trust', write('sandbox-trust.json', sandboxTrust([v3Sepolia])),
        '--ethereum-rpc', `${SEPOLIA}=${url}`,
      ]);
      expect(code).toBe(4);
      expect(out).toMatch(/^verdict: VERIFIED \(SANDBOX: test evidence, no evidentiary value\)\n/);
      expect(out).toMatch(/on Sepolia \(chain 11155111\) 0xa3a3/);
      expect(out).toMatch(/Witnium sandbox: test evidence, no evidentiary value\./);
    });

    it('exits 0 for a verified 2.4 live pack, and 1 for that pack under sandbox trust', async () => {
      const pack = write('live.json', pack24('live', [inclusion(primary(H))]));
      expect(await main(['--pack', pack, '--trust', write('live-trust.json', trust([v3Trust])), '--ethereum-rpc', `1=${url}`])).toBe(0);
      expect(out).toMatch(/^verdict: VERIFIED\n/);
      expect(out).toMatch(/on Ethereum mainnet \(chain 1\) 0xa3a3/);
      out = '';
      expect(await main(['--pack', pack, '--trust', write('sb-trust.json', sandboxTrust([v3Trust])), '--ethereum-rpc', `1=${url}`, '--json'])).toBe(1);
      expect(JSON.parse(out)).toMatchObject({ verdict: 'invalid', environment: null });
    });
  });
});
