/**
 * Ethereum anchors: tree hashing for the two leaf formats, and reading
 * anchors from the anchor contracts through the verifier user's own RPC.
 *
 * Leaf format v1 (ChainAnchor): leaves are raw witness ids, internal nodes
 * keccak256(left ‖ right). Leaf format v2 (ChainAnchorV2): witness leaves keccak256(0x00 ‖ witnessId
 * ‖ witnessRecordCommitment), the history leaf (tag 0x02), internal nodes
 * keccak256(0x01 ‖ left ‖ right). Both pair an odd last node with itself.
 *
 * Anchors are read with eth_call at the `finalized` block tag, so only
 * anchors Ethereum has finalized count. An anchor present at `latest` but
 * not yet finalized makes the result inconclusive, not invalid.
 *
 * ChainAnchorV3 (pack 2.3) entries are read with primaryOf / supplementOf,
 * and the history-bearing anchors of a chain (E(s), S9) are discovered from
 * the anchor contracts' event logs up to the finalized block. ChainAnchorV3
 * checks each anchor's history leaf against its root before it emits the
 * history head and index in the event (SPEC.md §5.2).
 */

import { AbiCoder, Interface, concat, decodeBytes32String, getAddress, keccak256 } from 'ethers';
import type { MerklePath, RegistryVersion } from './pack-types';

const LEAF_TAG = '0x00';
const INTERNAL_TAG = '0x01';

export type LeafFormat = 'v1' | 'v2';

export class MerklePathError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'MerklePathError';
  }
}

export function walk(format: LeafFormat, leaf: string, path: MerklePath): string {
  if (path.siblings.length !== path.positions.length) {
    throw new MerklePathError('Merkle path: siblings and positions differ in length');
  }
  let h = leaf.toLowerCase();
  path.siblings.forEach((sibling, i) => {
    const [l, r] = path.positions[i] ? [h, sibling] : [sibling, h];
    h = format === 'v1' ? keccak256(concat([l, r])) : keccak256(concat([INTERNAL_TAG, l, r]));
  });
  return h;
}

export function witnessRecordCommitment(args: {
  contract: string;
  registryVersion: RegistryVersion;
  signers: string[];
  metadataCommitment: string;
  revealAfter: number;
}): string {
  return keccak256(
    AbiCoder.defaultAbiCoder().encode(
      ['address', 'uint256', 'bytes32[]', 'bytes32', 'uint256'],
      [
        getAddress(args.contract),
        args.registryVersion,
        args.signers.map((s) => '0x' + s),
        '0x' + args.metadataCommitment,
        args.revealAfter,
      ],
    ),
  );
}

export function witnessLeafV2(witnessId: string, commitment: string): string {
  return keccak256(concat([LEAF_TAG, '0x' + witnessId, commitment]));
}

// ───────────────────────────────────────────────────────────── Ethereum

export interface OnChainAnchor {
  merkleRoot: string;
  besuBlockHash: string;
  besuBlockNumber: number;
  periodStart: number;
  periodEnd: number;
  witnessCount: number;
  /** Ethereum block time of the anchoring transaction. */
  createdAt: number;
}

/** `finalized`, `latest`, or a block number (pack 2.3 pins one finalized block per chain). */
export type BlockTag = 'finalized' | 'latest' | number;

/** ChainAnchorV3 primaryOf(periodStart). kind: 0 none, 1 primary, 2 gap. */
export interface V3PrimaryEntry {
  kind: 0 | 1 | 2;
  root: string;
  cpHash: string;
  effCpHash: string;
  witnessCount: number;
  /** The checkpoint as anchored: the history leaf's height (S6). */
  cpNumber: number;
  /** The effective checkpoint after any V3_CHECKPOINT_FIX. */
  effCpNumber: number;
  createdAt: number;
  /** The entry covers [periodStart, periodEnd): 1 to 24 whole hours. */
  periodEnd: number;
}

/** ChainAnchorV3 supplementOf(periodStart, index). */
export interface V3SupplementEntry {
  root: string;
  cpHash: string;
  refRoot: string;
  reasonHash: string;
  witnessCount: number;
  cpNumber: number;
  createdAt: number;
  /** 0 LEGACY_ANCHOR, 1 LEGACY_ABSENT, 2 V3_PRIMARY, 3 V3_GAP, 4 V3_CHECKPOINT_FIX. */
  refKind: number;
}

/** An event log, with its position in the chain. */
export interface EthLog {
  blockNumber: number;
  transactionIndex: number;
  logIndex: number;
  topics: string[];
  data: string;
}

/** The Ethereum reads the verifier needs. The RPC is the verifier user's choice. */
export interface EthereumClient {
  chainId(): Promise<number>;
  /** The anchor as of `tag`, or null when it does not exist there. */
  getAnchor(contract: string, anchorId: number, tag: BlockTag): Promise<OnChainAnchor | null>;
  /** ChainAnchorV2/V3 `leafFormat()` as a string. */
  leafFormat(contract: string): Promise<string>;
  /** The number of the `finalized` block. */
  finalizedBlockNumber(): Promise<number>;
  /** The timestamp of block `n`. */
  blockTimestamp(n: number): Promise<number>;
  /** eth_getLogs of one contract over [fromBlock, toBlock]; topics as eth_getLogs takes them. */
  getLogs(filter: { address: string; topics: Array<string | string[] | null>; fromBlock: number; toBlock: number }): Promise<EthLog[]>;
  /** ChainAnchorV3 primaryOf(periodStart) as of `tag`. */
  v3Primary(contract: string, periodStart: number, tag: BlockTag): Promise<V3PrimaryEntry>;
  /** ChainAnchorV3 supplementOf(periodStart, index) as of `tag`, or null when there is no such index. */
  v3Supplement(contract: string, periodStart: number, index: number, tag: BlockTag): Promise<V3SupplementEntry | null>;
  /** ChainAnchorV3 MAX_LAG() as of `tag`. */
  v3MaxLag(contract: string, tag: BlockTag): Promise<number>;
}

/** @internal ethers ABI coder; kept out of the published types (ethers is bundled, not a dependency). */
const anchorInterface = new Interface([
  'function getAnchor(uint256 anchorId) view returns (bytes32 merkleRoot, bytes32 besuBlockHash, uint256 besuBlockNumber, uint256 periodStart, uint256 periodEnd, uint256 witnessCount, uint256 createdAt, bool exists)',
  'function leafFormat() view returns (bytes32)',
  'event AnchorCreated(uint256 indexed anchorId, bytes32 merkleRoot, bytes32 besuBlockHash, uint256 besuBlockNumber, uint256 periodStart, uint256 periodEnd, uint256 witnessCount, uint256 createdAt, bytes32 leafFormat)',
]);

/** ChainAnchorV3: what the verifier reads. */
/** @internal */
const anchorV3Interface = new Interface([
  'function MAX_LAG() view returns (uint64)',
  'function primaryOf(uint64 periodStart) view returns ((bytes32 root, bytes32 cpHash, bytes32 effCpHash, uint64 witnessCount, uint64 cpNumber, uint64 effCpNumber, uint64 createdAt, uint64 periodEnd, uint8 kind))',
  'function supplementCount(uint64 periodStart) view returns (uint256)',
  'function supplementOf(uint64 periodStart, uint256 i) view returns ((bytes32 root, bytes32 cpHash, bytes32 refRoot, bytes32 reasonHash, uint64 witnessCount, uint64 cpNumber, uint64 createdAt, uint8 refKind))',
  'event PrimaryAnchored(uint64 indexed periodStart, uint64 periodEnd, bytes32 root, uint64 witnessCount, uint64 besuCheckpointNumber, bytes32 besuCheckpointHash, uint64 historyIndex, bytes32 historyHead, bytes32 leafFormat)',
  'event SupplementAnchored(uint64 indexed periodStart, uint256 indexed index, bytes32 root, uint64 witnessCount, uint64 besuCheckpointNumber, bytes32 besuCheckpointHash, uint8 refKind, uint256 refChainId, address refContract, uint256 refAnchorId, bytes32 refRoot, bytes32 reasonHash, uint64 historyIndex, bytes32 historyHead, bytes32 leafFormat)',
]);

export const TOPICS = {
  anchorCreated: anchorInterface.getEvent('AnchorCreated')!.topicHash,
  primaryAnchored: anchorV3Interface.getEvent('PrimaryAnchored')!.topicHash,
  supplementAnchored: anchorV3Interface.getEvent('SupplementAnchored')!.topicHash,
};

export class EthereumRpcError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'EthereumRpcError';
  }
}

/** JSON-RPC over HTTP(S) with `fetch`. No retries, no fallbacks. */
export class JsonRpcEthereumClient implements EthereumClient {
  private id = 0;

  constructor(private readonly url: string) {
    if (!/^https?:\/\//.test(url)) throw new EthereumRpcError(`Ethereum RPC URL must be http(s): ${url}`);
  }

  private async call(method: string, params: unknown[]): Promise<unknown> {
    let res: Response;
    try {
      res = await fetch(this.url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: ++this.id, method, params }),
        redirect: 'error',
      });
    } catch (e) {
      throw new EthereumRpcError(`${method}: ${(e as Error).message}`);
    }
    if (!res.ok) throw new EthereumRpcError(`${method}: HTTP ${res.status}`);
    let body: unknown;
    try {
      body = await res.json();
    } catch (e) {
      throw new EthereumRpcError(`${method}: the answer is not JSON: ${(e as Error).message}`);
    }
    if (body === null || typeof body !== 'object' || Array.isArray(body)) {
      throw new EthereumRpcError(`${method}: the answer is not a JSON-RPC response`);
    }
    const envelope = body as { result?: unknown; error?: { message?: unknown } };
    if (envelope.error !== undefined) {
      const message = typeof envelope.error?.message === 'string' ? envelope.error.message : 'error';
      throw new EthereumRpcError(`${method}: ${message}`);
    }
    if (!('result' in envelope)) throw new EthereumRpcError(`${method}: no result`);
    return envelope.result;
  }

  async chainId(): Promise<number> {
    const r = await this.call('eth_chainId', []);
    if (typeof r !== 'string' || !/^0x[0-9a-fA-F]+$/.test(r)) throw new EthereumRpcError('eth_chainId: not a quantity');
    return Number(BigInt(r));
  }

  private async ethCall(contract: string, data: string, tag: BlockTag): Promise<string> {
    const block = typeof tag === 'number' ? '0x' + tag.toString(16) : tag;
    const r = await this.call('eth_call', [{ to: contract, data }, block]);
    if (typeof r !== 'string' || !/^0x[0-9a-fA-F]*$/.test(r)) throw new EthereumRpcError('eth_call: not hex data');
    return r;
  }

  async getAnchor(contract: string, anchorId: number, tag: BlockTag): Promise<OnChainAnchor | null> {
    const data = anchorInterface.encodeFunctionData('getAnchor', [anchorId]);
    const out = decodeResult('getAnchor', await this.ethCall(contract, data, tag));
    if (!(out[7] as boolean)) return null;
    return {
      merkleRoot: (out[0] as string).toLowerCase(),
      besuBlockHash: (out[1] as string).toLowerCase(),
      besuBlockNumber: Number(out[2]),
      periodStart: Number(out[3]),
      periodEnd: Number(out[4]),
      witnessCount: Number(out[5]),
      createdAt: Number(out[6]),
    };
  }

  async leafFormat(contract: string): Promise<string> {
    const data = anchorInterface.encodeFunctionData('leafFormat', []);
    const out = decodeResult('leafFormat', await this.ethCall(contract, data, 'finalized'));
    try {
      return decodeBytes32String(out[0] as string);
    } catch (e) {
      throw new EthereumRpcError(`leafFormat(): ${(e as Error).message}`);
    }
  }

  private async block(tag: string): Promise<{ number: number; timestamp: number }> {
    const r = await this.call('eth_getBlockByNumber', [tag, false]);
    if (r === null || typeof r !== 'object' || Array.isArray(r)) {
      throw new EthereumRpcError(`eth_getBlockByNumber(${tag}): no block`);
    }
    const b = r as { number?: unknown; timestamp?: unknown };
    return { number: quantity(b.number, 'block number'), timestamp: quantity(b.timestamp, 'block timestamp') };
  }

  async finalizedBlockNumber(): Promise<number> {
    return (await this.block('finalized')).number;
  }

  async blockTimestamp(n: number): Promise<number> {
    const b = await this.block('0x' + n.toString(16));
    if (b.number !== n) throw new EthereumRpcError(`eth_getBlockByNumber(${n}) answered block ${b.number}`);
    return b.timestamp;
  }

  async getLogs(filter: {
    address: string;
    topics: Array<string | string[] | null>;
    fromBlock: number;
    toBlock: number;
  }): Promise<EthLog[]> {
    const r = await this.call('eth_getLogs', [
      {
        address: filter.address,
        topics: filter.topics,
        fromBlock: '0x' + filter.fromBlock.toString(16),
        toBlock: '0x' + filter.toBlock.toString(16),
      },
    ]);
    if (!Array.isArray(r)) throw new EthereumRpcError('eth_getLogs: not an array');
    return r.map((raw: unknown) => {
      const l = raw as Record<string, unknown>;
      if (l === null || typeof l !== 'object') throw new EthereumRpcError('eth_getLogs: not a log');
      if (l.removed === true) throw new EthereumRpcError('eth_getLogs: a removed log in the finalized range');
      if (typeof l.address !== 'string' || l.address.toLowerCase() !== filter.address.toLowerCase()) {
        throw new EthereumRpcError('eth_getLogs: a log from another address');
      }
      if (!Array.isArray(l.topics) || l.topics.some((t) => typeof t !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(t))) {
        throw new EthereumRpcError('eth_getLogs: malformed topics');
      }
      if (typeof l.data !== 'string' || !/^0x([0-9a-fA-F]{2})*$/.test(l.data)) {
        throw new EthereumRpcError('eth_getLogs: malformed data');
      }
      const log: EthLog = {
        blockNumber: quantity(l.blockNumber, 'log blockNumber'),
        transactionIndex: quantity(l.transactionIndex, 'log transactionIndex'),
        logIndex: quantity(l.logIndex, 'log logIndex'),
        topics: (l.topics as string[]).map((t) => t.toLowerCase()),
        data: l.data.toLowerCase(),
      };
      if (log.blockNumber < filter.fromBlock || log.blockNumber > filter.toBlock) {
        throw new EthereumRpcError('eth_getLogs: a log outside the requested range');
      }
      return log;
    });
  }

  private async v3Call(contract: string, fn: string, args: unknown[], tag: BlockTag) {
    const data = anchorV3Interface.encodeFunctionData(fn, args);
    const out = await this.ethCall(contract, data, tag);
    try {
      return anchorV3Interface.decodeFunctionResult(fn, out);
    } catch (e) {
      throw new EthereumRpcError(`${fn}(): the answer does not decode: ${(e as Error).message}`);
    }
  }

  async v3Primary(contract: string, periodStart: number, tag: BlockTag): Promise<V3PrimaryEntry> {
    const p = (await this.v3Call(contract, 'primaryOf', [periodStart], tag))[0] as Record<string, unknown>;
    const kind = Number(p.kind);
    if (kind !== 0 && kind !== 1 && kind !== 2) throw new EthereumRpcError(`primaryOf(): unknown kind ${kind}`);
    return {
      kind,
      root: (p.root as string).toLowerCase(),
      cpHash: (p.cpHash as string).toLowerCase(),
      effCpHash: (p.effCpHash as string).toLowerCase(),
      witnessCount: Number(p.witnessCount),
      cpNumber: Number(p.cpNumber),
      effCpNumber: Number(p.effCpNumber),
      createdAt: Number(p.createdAt),
      periodEnd: Number(p.periodEnd),
    };
  }

  async v3Supplement(contract: string, periodStart: number, index: number, tag: BlockTag): Promise<V3SupplementEntry | null> {
    const count = Number((await this.v3Call(contract, 'supplementCount', [periodStart], tag))[0]);
    if (index >= count) return null;
    const s = (await this.v3Call(contract, 'supplementOf', [periodStart, index], tag))[0] as Record<string, unknown>;
    return {
      root: (s.root as string).toLowerCase(),
      cpHash: (s.cpHash as string).toLowerCase(),
      refRoot: (s.refRoot as string).toLowerCase(),
      reasonHash: (s.reasonHash as string).toLowerCase(),
      witnessCount: Number(s.witnessCount),
      cpNumber: Number(s.cpNumber),
      createdAt: Number(s.createdAt),
      refKind: Number(s.refKind),
    };
  }

  async v3MaxLag(contract: string, tag: BlockTag): Promise<number> {
    return Number((await this.v3Call(contract, 'MAX_LAG', [], tag))[0]);
  }
}

function quantity(v: unknown, what: string): number {
  if (typeof v !== 'string' || !/^0x[0-9a-fA-F]+$/.test(v)) throw new EthereumRpcError(`${what} is not a quantity`);
  const n = Number(BigInt(v));
  if (!Number.isSafeInteger(n)) throw new EthereumRpcError(`${what} is too large`);
  return n;
}

/** A decoded history-bearing anchor event (S9 discovery). */
export interface AnchorEvent {
  kind: 'chain-anchor-v2' | 'chain-anchor-v3';
  /** chain-anchor-v2 */
  anchorId: number | null;
  /** chain-anchor-v3 */
  periodStart: number | null;
  /** chain-anchor-v3: null for a primary, the index for a supplement. */
  supplementIndex: number | null;
  root: string;
  /** The anchored checkpoint: the history leaf's height (S6). */
  checkpoint: number;
  checkpointHash: string;
  /** chain-anchor-v2: createdAt from the event; V3 events carry none (null). */
  createdAt: number | null;
  /**
   * chain-anchor-v3: the history head c_n and index n the contract proved in
   * the root at `checkpoint`; null for chain-anchor-v2, whose events carry none.
   */
  history: { head: string; index: number } | null;
  /** SupplementAnchored only: the reference as the supplement recorded it. */
  supplementRef: {
    refKind: number;
    refChainId: number;
    refContract: string;
    refAnchorId: number;
    refRoot: string;
  } | null;
}

/** Decodes AnchorCreated, PrimaryAnchored or SupplementAnchored. */
export function decodeAnchorEvent(log: EthLog): AnchorEvent {
  const topic = log.topics[0];
  try {
    if (topic === TOPICS.anchorCreated) {
      const e = anchorInterface.parseLog(log)!;
      return {
        kind: 'chain-anchor-v2',
        anchorId: Number(e.args.anchorId),
        periodStart: null,
        supplementIndex: null,
        root: (e.args.merkleRoot as string).toLowerCase(),
        checkpoint: Number(e.args.besuBlockNumber),
        checkpointHash: (e.args.besuBlockHash as string).toLowerCase(),
        createdAt: Number(e.args.createdAt),
        history: null,
        supplementRef: null,
      };
    }
    const e = anchorV3Interface.parseLog(log)!;
    const supplement = topic === TOPICS.supplementAnchored;
    return {
      kind: 'chain-anchor-v3',
      anchorId: null,
      periodStart: Number(e.args.periodStart),
      supplementIndex: supplement ? Number(e.args.index) : null,
      root: (e.args.root as string).toLowerCase(),
      checkpoint: Number(e.args.besuCheckpointNumber),
      checkpointHash: (e.args.besuCheckpointHash as string).toLowerCase(),
      createdAt: null,
      history: { head: (e.args.historyHead as string).toLowerCase(), index: Number(e.args.historyIndex) },
      supplementRef: supplement
        ? {
            refKind: Number(e.args.refKind),
            refChainId: Number(e.args.refChainId),
            refContract: (e.args.refContract as string).toLowerCase(),
            refAnchorId: Number(e.args.refAnchorId),
            refRoot: (e.args.refRoot as string).toLowerCase(),
          }
        : null,
    };
  } catch (e) {
    throw new EthereumRpcError(`an anchor event does not decode: ${(e as Error).message}`);
  }
}

/** An eth_call answer that does not decode (no contract there, or not an anchor contract). */
function decodeResult(fn: 'getAnchor' | 'leafFormat', data: string) {
  try {
    return anchorInterface.decodeFunctionResult(fn, data);
  } catch (e) {
    throw new EthereumRpcError(`${fn}(): the answer does not decode: ${(e as Error).message}`);
  }
}

/** ABI-encode a getAnchor result (for RPC fakes in tests and tools). */
export function encodeGetAnchorResult(a: OnChainAnchor | null): string {
  return anchorInterface.encodeFunctionResult(
    'getAnchor',
    a === null
      ? ['0x' + '0'.repeat(64), '0x' + '0'.repeat(64), 0, 0, 0, 0, 0, false]
      : [a.merkleRoot, a.besuBlockHash, a.besuBlockNumber, a.periodStart, a.periodEnd, a.witnessCount, a.createdAt, true],
  );
}

/** @internal */
export { anchorInterface, anchorV3Interface };
