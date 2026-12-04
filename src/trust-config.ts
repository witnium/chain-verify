/**
 * The verifier's trust configuration: everything the verifier takes as
 * given, supplied by the verifier operator and never learned from a pack.
 *
 *   environment        which evidence the configuration is for: Witnium's
 *                      production (`live`) or the Witnium sandbox
 *                      (`sandbox`, test evidence with no evidentiary value);
 *                      stated by the operator, never inferred (SPEC.md §4.0)
 *   issuers            Ed25519 keys whose pack signatures are accepted
 *   identityAttesters  Ed25519 keys whose identity attestations are accepted
 *   besu               the chain id, genesis hash and genesis validator set
 *                      (entry 0 of the validator history)
 *   registryCode       creation-code pins: which deployed bytecode is a
 *                      genuine WitnessRegistry of which version
 *   anchors            recognized anchor contracts: Ethereum chain id,
 *                      address, kind, (ChainAnchorV2) the first anchor id
 *                      that carries a validator-history leaf, and, for every
 *                      history-bearing contract, the block its log
 *                      discovery starts from (S9, pack 2.3)
 *
 * Every field is required. Validation is strict: unknown keys, duplicates
 * and malformed values are errors.
 */

import type { RegistryCodePin } from './registry';
import type { Environment, RegistryVersion } from './pack-types';

export interface TrustedEd25519Key {
  publicKey: string;
  role: 'current' | 'historical';
}

export type AnchorKind = 'chain-anchor-v1' | 'chain-anchor-v2' | 'chain-anchor-v3';

export interface TrustedAnchor {
  chainId: number;
  contract: string;
  kind: AnchorKind;
  /**
   * chain-anchor-v2 only: anchors with an id ≥ this carry a history leaf;
   * null when none does. Must be null for chain-anchor-v1 and
   * chain-anchor-v3 (every V3 primary and supplement carries one).
   */
  historyFromAnchorId: number | null;
  /**
   * The first Ethereum block searched for the contract's anchor events
   * (its deployment block, or any block before its first history-bearing
   * anchor). Required (≥ 0) exactly for history-bearing contracts:
   * chain-anchor-v3, and chain-anchor-v2 with a historyFromAnchorId; null
   * otherwise.
   */
  fromBlock: number | null;
}

export interface TrustConfig {
  environment: Environment;
  issuers: TrustedEd25519Key[];
  identityAttesters: TrustedEd25519Key[];
  besu: { chainId: number; genesisHash: string; genesisValidators: string[] };
  registryCode: RegistryCodePin[];
  anchors: TrustedAnchor[];
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v);

function onlyKeys(v: Record<string, unknown>, keys: string[], where: string): void {
  const extra = Object.keys(v).filter((k) => !keys.includes(k));
  if (extra.length > 0) throw new Error(`${where}: unknown field(s) ${extra.join(', ')}`);
  const missing = keys.filter((k) => !(k in v));
  if (missing.length > 0) throw new Error(`${where}: missing field(s) ${missing.join(', ')}`);
}

const positiveInt = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 1;
const nonNegativeInt = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0;
const hex = (v: unknown, bytes: number): v is string =>
  typeof v === 'string' && new RegExp(`^0x[0-9a-f]{${bytes * 2}}$`).test(v);

function keys(value: unknown, where: string): TrustedEd25519Key[] {
  if (!Array.isArray(value)) throw new Error(`${where} must be an array`);
  const seen = new Set<string>();
  return value.map((k, i) => {
    if (!isRecord(k)) throw new Error(`${where}[${i}] must be an object`);
    onlyKeys(k, ['publicKey', 'role'], `${where}[${i}]`);
    if (!hex(k.publicKey, 32)) throw new Error(`${where}[${i}].publicKey must be a lowercase 0x-prefixed 32-byte key`);
    if (k.role !== 'current' && k.role !== 'historical') throw new Error(`${where}[${i}].role must be current or historical`);
    if (seen.has(k.publicKey)) throw new Error(`${where} lists ${k.publicKey} twice`);
    seen.add(k.publicKey);
    return { publicKey: k.publicKey, role: k.role };
  });
}

/** Validate untyped JSON as a trust configuration. Throws with the first problem. */
export function parseTrustConfig(value: unknown): TrustConfig {
  if (!isRecord(value)) throw new Error('trust configuration must be a JSON object');
  onlyKeys(value, ['environment', 'issuers', 'identityAttesters', 'besu', 'registryCode', 'anchors'], 'trust configuration');
  const environment = value.environment;
  if (environment !== 'live' && environment !== 'sandbox') throw new Error('environment must be live or sandbox');

  const issuers = keys(value.issuers, 'issuers');
  if (issuers.length === 0) throw new Error('issuers must list at least one key');
  const identityAttesters = keys(value.identityAttesters, 'identityAttesters');

  const besu = value.besu;
  if (!isRecord(besu)) throw new Error('besu must be an object');
  onlyKeys(besu, ['chainId', 'genesisHash', 'genesisValidators'], 'besu');
  if (!positiveInt(besu.chainId)) throw new Error('besu.chainId must be a positive integer');
  if (!hex(besu.genesisHash, 32)) throw new Error('besu.genesisHash must be a lowercase 0x-prefixed hash');
  if (!Array.isArray(besu.genesisValidators) || besu.genesisValidators.length === 0) {
    throw new Error('besu.genesisValidators must be a non-empty array');
  }
  const genesisValidators = besu.genesisValidators.map((v, i) => {
    if (!hex(v, 20)) throw new Error(`besu.genesisValidators[${i}] must be a lowercase address`);
    return v;
  });
  const sorted = [...genesisValidators].sort();
  if (sorted.some((v, i) => v !== genesisValidators[i] || (i > 0 && v === sorted[i - 1]))) {
    throw new Error('besu.genesisValidators must be sorted ascending and unique');
  }

  if (!Array.isArray(value.registryCode) || value.registryCode.length === 0) {
    throw new Error('registryCode must list at least one pin');
  }
  const registryCode = value.registryCode.map((p, i): RegistryCodePin => {
    if (!isRecord(p)) throw new Error(`registryCode[${i}] must be an object`);
    onlyKeys(p, ['registryVersion', 'initCodeHash', 'initCodeLength'], `registryCode[${i}]`);
    if (![2, 3, 4, 5].includes(p.registryVersion as number)) throw new Error(`registryCode[${i}].registryVersion must be 2, 3, 4 or 5`);
    if (!hex(p.initCodeHash, 32)) throw new Error(`registryCode[${i}].initCodeHash must be a lowercase hash`);
    if (!positiveInt(p.initCodeLength)) throw new Error(`registryCode[${i}].initCodeLength must be a positive integer`);
    return {
      registryVersion: p.registryVersion as RegistryVersion,
      initCodeHash: p.initCodeHash,
      initCodeLength: p.initCodeLength,
    };
  });

  if (!Array.isArray(value.anchors) || value.anchors.length === 0) throw new Error('anchors must list at least one contract');
  const seen = new Set<string>();
  const v2HistoryChains = new Set<number>();
  const anchors = value.anchors.map((a, i): TrustedAnchor => {
    if (!isRecord(a)) throw new Error(`anchors[${i}] must be an object`);
    onlyKeys(a, ['chainId', 'contract', 'kind', 'historyFromAnchorId', 'fromBlock'], `anchors[${i}]`);
    if (!positiveInt(a.chainId)) throw new Error(`anchors[${i}].chainId must be a positive integer`);
    if (!hex(a.contract, 20)) throw new Error(`anchors[${i}].contract must be a lowercase address`);
    if (a.kind !== 'chain-anchor-v1' && a.kind !== 'chain-anchor-v2' && a.kind !== 'chain-anchor-v3') {
      throw new Error(`anchors[${i}].kind must be chain-anchor-v1, chain-anchor-v2 or chain-anchor-v3`);
    }
    if (a.historyFromAnchorId !== null && !positiveInt(a.historyFromAnchorId)) {
      throw new Error(`anchors[${i}].historyFromAnchorId must be a positive integer or null`);
    }
    if (a.kind === 'chain-anchor-v1' && a.historyFromAnchorId !== null) {
      throw new Error(`anchors[${i}]: chain-anchor-v1 contracts carry no history leaf`);
    }
    if (a.kind === 'chain-anchor-v3' && a.historyFromAnchorId !== null) {
      throw new Error(`anchors[${i}]: chain-anchor-v3 entries all carry a history leaf; historyFromAnchorId must be null`);
    }
    const historyBearing = a.kind === 'chain-anchor-v3' || a.historyFromAnchorId !== null;
    if (historyBearing && !nonNegativeInt(a.fromBlock)) {
      throw new Error(`anchors[${i}].fromBlock must be a non-negative integer: the contract carries history leaves`);
    }
    if (!historyBearing && a.fromBlock !== null) {
      throw new Error(`anchors[${i}].fromBlock must be null: the contract carries no history leaf`);
    }
    const key = `${a.chainId}:${a.contract}`;
    if (seen.has(key)) throw new Error(`anchors lists ${key} twice`);
    seen.add(key);
    if (a.kind === 'chain-anchor-v2' && a.historyFromAnchorId !== null) {
      // Pack 2.0 orders a V2 contract's history-bearing anchors by id, which
      // is Ethereum-position order only within one contract. ChainAnchorV3
      // contracts may share the chain: pack 2.3 orders by log position.
      if (v2HistoryChains.has(a.chainId)) {
        throw new Error(
          `anchors: more than one history-bearing contract on chain ${a.chainId} of kind chain-anchor-v2 is not supported`,
        );
      }
      v2HistoryChains.add(a.chainId);
    }
    return {
      chainId: a.chainId,
      contract: a.contract,
      kind: a.kind,
      historyFromAnchorId: a.historyFromAnchorId as number | null,
      fromBlock: a.fromBlock as number | null,
    };
  });

  return {
    environment,
    issuers,
    identityAttesters,
    besu: { chainId: besu.chainId, genesisHash: besu.genesisHash, genesisValidators },
    registryCode,
    anchors,
  };
}
