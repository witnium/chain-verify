/**
 * WitnessRegistry v2–v5: constructor arguments, createWitness calldata,
 * events, the exact bytes each witness signer and the owner signed, and the
 * witness-id derivations. Everything here is reconstructed from proven
 * calldata and block data, never from values a pack asserts.
 *
 * Signed payloads (versioned; each is JSON.stringify output, hex lowercase
 * without 0x):
 *   v3: {witnessId, dataId, timestamp, nonce}
 *       metadataCommitment, revealAfter and the co-signer list are NOT
 *       signed (previousWitnessId is, through witnessId).
 *   v4: {dataId, userTimestamp, nonce, previousWitnessId, requiredSigners}
 *       metadataCommitment and revealAfter are NOT signed.
 *   v5: v4 + {drandRound, tlockCiphertextHash, metadataCommitment, revealAfter}
 * v2 has no signer list on chain; its witness id cannot be recomputed from
 * chain data (the API hashed an ISO timestamp with milliseconds the chain
 * does not store), so v2 witnesses support existence and anchor inclusion
 * only.
 *
 * Owner operations sign
 *   {op, contract, nonce, newKey | key}   (op 1 add, 2 revoke, 3 pause, 4 unpause)
 * where `contract` is the registry address as the API held it. Two spellings
 * exist historically: lowercase and EIP-55 checksum. Both are accepted and
 * the one that verifies is reported.
 */

import { AbiCoder, Interface, getAddress, keccak256, sha256, solidityPacked } from 'ethers';
import { ed25519Verify } from './ed25519';
import type { RegistryVersion } from './pack-types';
import type { ProvenTransaction } from './besu-evidence';

export class RegistryError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RegistryError';
  }
}

const ZERO32 = '0x' + '0'.repeat(64);
const abi = AbiCoder.defaultAbiCoder();

const CREATE_WITNESS: Record<RegistryVersion, string> = {
  2: 'function createWitness(bytes32 witnessId, bytes32 dataId, uint256 timestamp, bytes32 previousWitnessId, bytes32 nonce, bytes32 signatureR, bytes32 signatureS)',
  3: 'function createWitness(bytes32 witnessId, bytes32 dataId, uint256 timestamp, bytes32 previousWitnessId, bytes32 nonce, bytes32 metadataCommitment, uint256 revealAfter, tuple(bytes32 pubKey, bytes32 sigR, bytes32 sigS)[] signers)',
  4: 'function createWitness(bytes32 dataId, string userTimestamp, bytes32 previousWitnessId, bytes32 nonce, bytes32 metadataCommitment, uint256 revealAfter, tuple(bytes32 pubKey, bytes32 sigR, bytes32 sigS)[] signers)',
  5: 'function createWitness(bytes32 dataId, string userTimestamp, bytes32 previousWitnessId, bytes32 nonce, bytes32 metadataCommitment, uint256 revealAfter, uint64 drandRound, bytes tlockCiphertext, tuple(bytes32 pubKey, bytes32 sigR, bytes32 sigS)[] signers)',
};

const WITNESS_CREATED: Record<RegistryVersion, string> = {
  2: 'event WitnessCreated(bytes32 indexed witnessId, bytes32 indexed dataId, uint256 timestamp, uint256 blockNumber, bytes32 previousWitnessId, bytes32 nonce)',
  3: 'event WitnessCreated(bytes32 indexed witnessId, bytes32 indexed dataId, uint256 timestamp, uint256 blockNumber, bytes32 previousWitnessId, uint8 signerCount, bool timeLocked)',
  4: 'event WitnessCreated(bytes32 indexed witnessId, bytes32 indexed dataId, uint256 timestamp, uint256 blockNumber, bytes32 previousWitnessId, uint8 signerCount, bool timeLocked, bool hasUserTimestamp)',
  5: 'event WitnessCreated(bytes32 indexed witnessId, bytes32 indexed dataId, uint256 timestamp, uint256 blockNumber, bytes32 previousWitnessId, uint8 signerCount, bool timeLocked, bool hasUserTimestamp, uint64 drandRound)',
};

const witnessIface = (v: RegistryVersion) => new Interface([CREATE_WITNESS[v], WITNESS_CREATED[v]]);

/** @internal ethers ABI coder; kept out of the published types (ethers is bundled, not a dependency). */
export const ownerOpInterface = new Interface([
  'function addSigningKey(bytes32 newKey, uint256 nonce, bytes32 ownerSigR, bytes32 ownerSigS)',
  'function revokeSigningKey(bytes32 key, uint256 nonce, bytes32 ownerSigR, bytes32 ownerSigS)',
  'function pause(uint256 nonce, bytes32 ownerSigR, bytes32 ownerSigS)',
  'function unpause(uint256 nonce, bytes32 ownerSigR, bytes32 ownerSigS)',
  'event SigningKeyAdded(bytes32 indexed pubKey, uint256 ownerNonce)',
  'event SigningKeyRevoked(bytes32 indexed pubKey, uint256 ownerNonce)',
  'event Paused(uint256 ownerNonce)',
  'event Unpaused(uint256 ownerNonce)',
]);

const strip = (h: string): string => h.slice(2).toLowerCase();

// ─────────────────────────────────────────────────────────────── deployment

export interface RegistryCodePin {
  registryVersion: RegistryVersion;
  /** keccak256 of the creation code without constructor arguments. */
  initCodeHash: string;
  initCodeLength: number;
}

export interface Deployment {
  registryVersion: RegistryVersion;
  contractId: string;
  authorizedWallet: string;
  /** v3–v5 only. */
  ownerKey: string | null;
  /** v3–v5 only. */
  initialSigningKey: string | null;
  /** v2 only: the signing key string the v2 constructor stored. */
  v2SigningPublicKey: string | null;
}

/**
 * Identify a deployment by its pinned creation code and decode the
 * constructor arguments that follow it.
 */
export function decodeDeployment(
  tx: ProvenTransaction,
  pins: readonly RegistryCodePin[],
  expectedVersion: RegistryVersion,
): Deployment {
  const code = tx.data;
  const matches = pins.filter(
    (p) => code.length >= 2 + p.initCodeLength * 2 && keccak256(code.slice(0, 2 + p.initCodeLength * 2)) === p.initCodeHash,
  );
  if (matches.length === 0) {
    throw new RegistryError('the deployment creation code matches no registry code pinned in the trust configuration');
  }
  const pin = matches[0];
  if (matches.some((m) => m.registryVersion !== pin.registryVersion)) {
    throw new RegistryError('the deployment creation code matches pins of different registry versions');
  }
  if (pin.registryVersion !== expectedVersion) {
    throw new RegistryError(`the deployed code is registry v${pin.registryVersion}, the pack claims v${expectedVersion}`);
  }
  const args = '0x' + code.slice(2 + pin.initCodeLength * 2);
  try {
    if (pin.registryVersion === 2) {
      const [contractId, wallet, signingKey] = abi.decode(['string', 'address', 'string'], args);
      requireExact(args, abi.encode(['string', 'address', 'string'], [contractId, wallet, signingKey]));
      return {
        registryVersion: 2,
        contractId: contractId as string,
        authorizedWallet: (wallet as string).toLowerCase(),
        ownerKey: null,
        initialSigningKey: null,
        v2SigningPublicKey: signingKey as string,
      };
    }
    const types = ['string', 'address', 'bytes32', 'bytes32', 'bool'];
    const decoded = abi.decode(types, args);
    requireExact(args, abi.encode(types, [...decoded]));
    return {
      registryVersion: pin.registryVersion,
      contractId: decoded[0] as string,
      authorizedWallet: (decoded[1] as string).toLowerCase(),
      ownerKey: strip(decoded[2] as string),
      initialSigningKey: strip(decoded[3] as string),
      v2SigningPublicKey: null,
    };
  } catch (e) {
    if (e instanceof RegistryError) throw e;
    throw new RegistryError(`constructor arguments do not decode: ${(e as Error).message}`);
  }
}

function requireExact(actual: string, reencoded: string): void {
  if (actual.toLowerCase() !== reencoded.toLowerCase()) {
    throw new RegistryError('constructor arguments are not canonically encoded');
  }
}

// ─────────────────────────────────────────────────────────── witness creation

export interface WitnessSigner {
  pubKey: string;
  /** R ‖ S, 128 hex digits. */
  signature: string;
}

export interface WitnessCall {
  /** v2/v3: caller-supplied; v4/v5: null (derived by the contract). */
  witnessId: string | null;
  dataId: string;
  /** v2/v3: the caller-recorded unix time; v4/v5: null. */
  recordedTimestamp: number | null;
  userTimestamp: string;
  previousWitnessId: string | null;
  nonce: string;
  metadataCommitment: string;
  revealAfter: number;
  drandRound: number;
  tlockCiphertext: string;
  signers: WitnessSigner[];
}

export function decodeCreateWitness(version: RegistryVersion, data: string): WitnessCall {
  const parsed = witnessIface(version).parseTransaction({ data });
  if (!parsed || parsed.name !== 'createWitness') {
    throw new RegistryError(`the creation transaction is not a v${version} createWitness call`);
  }
  const a = parsed.args;
  const prev = (v: string) => (v.toLowerCase() === ZERO32 ? null : strip(v));
  if (version === 2) {
    return {
      witnessId: strip(a[0] as string),
      dataId: strip(a[1] as string),
      recordedTimestamp: Number(a[2]),
      userTimestamp: '',
      previousWitnessId: prev(a[3] as string),
      nonce: strip(a[4] as string),
      metadataCommitment: ZERO32.slice(2),
      revealAfter: 0,
      drandRound: 0,
      tlockCiphertext: '',
      signers: [],
    };
  }
  const signers = (a[a.length - 1] as Array<{ pubKey: string; sigR: string; sigS: string }>).map((s) => ({
    pubKey: strip(s.pubKey),
    signature: strip(s.sigR) + strip(s.sigS),
  }));
  if (version === 3) {
    return {
      witnessId: strip(a[0] as string),
      dataId: strip(a[1] as string),
      recordedTimestamp: Number(a[2]),
      userTimestamp: '',
      previousWitnessId: prev(a[3] as string),
      nonce: strip(a[4] as string),
      metadataCommitment: strip(a[5] as string),
      revealAfter: Number(a[6]),
      drandRound: 0,
      tlockCiphertext: '',
      signers,
    };
  }
  return {
    witnessId: null,
    dataId: strip(a[0] as string),
    recordedTimestamp: null,
    userTimestamp: a[1] as string,
    previousWitnessId: prev(a[2] as string),
    nonce: strip(a[3] as string),
    metadataCommitment: strip(a[4] as string),
    revealAfter: Number(a[5]),
    drandRound: version === 5 ? Number(a[6]) : 0,
    tlockCiphertext: version === 5 ? strip(a[7] as string) : '',
    signers,
  };
}

export interface WitnessCreatedLog {
  witnessId: string;
  dataId: string;
  timestamp: number;
  logIndex: number;
}

/** The registry's WitnessCreated logs in a proven receipt. */
export function witnessCreatedLogs(version: RegistryVersion, contract: string, tx: ProvenTransaction): WitnessCreatedLog[] {
  const iface = witnessIface(version);
  const topic = iface.getEvent('WitnessCreated')!.topicHash;
  return tx.logs
    .filter((l) => l.address === contract && l.topics[0] === topic)
    .map((l) => {
      const parsed = iface.parseLog({ topics: l.topics, data: l.data });
      if (!parsed) throw new RegistryError('a WitnessCreated log does not decode');
      return {
        witnessId: strip(parsed.args.witnessId as string),
        dataId: strip(parsed.args.dataId as string),
        timestamp: Number(parsed.args.timestamp),
        logIndex: l.index,
      };
    });
}

/** The witness id the registry derives (v4/v5) or the API derived (v3). */
export function deriveWitnessId(version: 3 | 4 | 5, call: WitnessCall, blockTimestamp: number): string {
  if (version === 3) {
    const input = call.previousWitnessId
      ? `${call.dataId}${call.recordedTimestamp}${call.nonce}${call.previousWitnessId}`
      : `${call.dataId}${call.recordedTimestamp}${call.nonce}`;
    return strip(sha256(new TextEncoder().encode(input)));
  }
  const prev = call.previousWitnessId ? '0x' + call.previousWitnessId : ZERO32;
  if (version === 4) {
    return strip(
      sha256(
        solidityPacked(
          ['bytes32', 'uint256', 'bytes', 'bytes32', 'bytes32'],
          ['0x' + call.dataId, blockTimestamp, new TextEncoder().encode(call.userTimestamp), '0x' + call.nonce, prev],
        ),
      ),
    );
  }
  return strip(
    sha256(
      solidityPacked(
        ['bytes32', 'uint256', 'bytes', 'bytes32', 'bytes32', 'uint64', 'bytes32'],
        [
          '0x' + call.dataId,
          blockTimestamp,
          new TextEncoder().encode(call.userTimestamp),
          '0x' + call.nonce,
          prev,
          call.drandRound,
          tlockHash(call),
        ],
      ),
    ),
  );
}

function tlockHash(call: WitnessCall): string {
  return call.tlockCiphertext.length === 0 ? ZERO32 : keccak256('0x' + call.tlockCiphertext);
}

export interface SignedPayload {
  bytes: string;
  /** Fields the signers' signatures do not cover. */
  unsignedFields: string[];
}

/** The exact payload each signer Ed25519-signed. */
export function signedPayload(version: 3 | 4 | 5, call: WitnessCall, witnessId: string): SignedPayload {
  if (version === 3) {
    return {
      bytes: JSON.stringify({
        witnessId,
        dataId: call.dataId,
        timestamp: call.recordedTimestamp,
        nonce: call.nonce,
      }),
      // previousWitnessId is bound through witnessId.
      unsignedFields: ['metadataCommitment', 'revealAfter', 'signer list'],
    };
  }
  const requiredSigners = call.signers.map((s) => s.pubKey);
  if (version === 4) {
    return {
      bytes: JSON.stringify({
        dataId: call.dataId,
        userTimestamp: call.userTimestamp,
        nonce: call.nonce,
        previousWitnessId: call.previousWitnessId,
        requiredSigners,
      }),
      unsignedFields: ['metadataCommitment', 'revealAfter'],
    };
  }
  return {
    bytes: JSON.stringify({
      dataId: call.dataId,
      userTimestamp: call.userTimestamp,
      nonce: call.nonce,
      previousWitnessId: call.previousWitnessId,
      requiredSigners,
      drandRound: call.drandRound,
      tlockCiphertextHash: strip(tlockHash(call)),
      metadataCommitment: call.metadataCommitment,
      revealAfter: call.revealAfter,
    }),
    unsignedFields: [],
  };
}

// ────────────────────────────────────────────────────────── owner operations

export type OwnerOpKind = 'add-signing-key' | 'revoke-signing-key' | 'pause' | 'unpause';

export interface OwnerOp {
  kind: OwnerOpKind;
  nonce: number;
  /** For key operations. */
  key: string | null;
  signature: string;
}

const OP_CODE: Record<OwnerOpKind, number> = {
  'add-signing-key': 1,
  'revoke-signing-key': 2,
  pause: 3,
  unpause: 4,
};

const OP_EVENT: Record<OwnerOpKind, string> = {
  'add-signing-key': 'SigningKeyAdded',
  'revoke-signing-key': 'SigningKeyRevoked',
  pause: 'Paused',
  unpause: 'Unpaused',
};

/** Decode an owner-operation call. Returns null for any other calldata. */
export function decodeOwnerOp(data: string): OwnerOp | null {
  let parsed;
  try {
    parsed = ownerOpInterface.parseTransaction({ data });
  } catch {
    return null;
  }
  if (!parsed) return null;
  const a = parsed.args;
  switch (parsed.name) {
    case 'addSigningKey':
    case 'revokeSigningKey':
      return {
        kind: parsed.name === 'addSigningKey' ? 'add-signing-key' : 'revoke-signing-key',
        key: strip(a[0] as string),
        nonce: Number(a[1]),
        signature: strip(a[2] as string) + strip(a[3] as string),
      };
    case 'pause':
    case 'unpause':
      return {
        kind: parsed.name,
        key: null,
        nonce: Number(a[0]),
        signature: strip(a[1] as string) + strip(a[2] as string),
      };
    default:
      return null;
  }
}

/** Require the receipt to carry the operation's own event from the registry. */
export function requireOwnerOpEvent(op: OwnerOp, contract: string, tx: ProvenTransaction): number {
  const event = ownerOpInterface.getEvent(OP_EVENT[op.kind])!;
  for (const l of tx.logs) {
    if (l.address !== contract || l.topics[0] !== event.topicHash) continue;
    const parsed = ownerOpInterface.parseLog({ topics: l.topics, data: l.data });
    if (!parsed) continue;
    const nonce = Number(parsed.args.ownerNonce);
    const key = op.key === null ? null : strip(parsed.args.pubKey as string);
    if (nonce === op.nonce && key === op.key) return l.index;
  }
  throw new RegistryError(`owner operation nonce ${op.nonce}: the receipt lacks its ${OP_EVENT[op.kind]} event`);
}

export type ContractSpelling = 'lowercase' | 'checksum';

/**
 * Verify the owner's Ed25519 signature on an operation. Returns the
 * contract-address spelling that verified, or null when neither does.
 */
export function verifyOwnerSignature(op: OwnerOp, contract: string, ownerKey: string): ContractSpelling | null {
  const extra =
    op.kind === 'add-signing-key' ? { newKey: op.key } : op.kind === 'revoke-signing-key' ? { key: op.key } : {};
  for (const [spelling, address] of [
    ['lowercase', contract.toLowerCase()],
    ['checksum', getAddress(contract)],
  ] as const) {
    const payload = JSON.stringify({ op: OP_CODE[op.kind], contract: address, nonce: op.nonce, ...extra });
    if (ed25519Verify(new TextEncoder().encode(payload), op.signature, ownerKey)) return spelling;
  }
  return null;
}
