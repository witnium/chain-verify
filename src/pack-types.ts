/**
 * Verification packs 2.0, 2.2, 2.3 and 2.4. The normative definitions are
 * `schema/pack-schema.v2.json`, `schema/pack-schema.v2.2.json`,
 * `schema/pack-schema.v2.3.json` and `schema/pack-schema.v2.4.json` together
 * with SPEC.md; these types mirror them. 2.2 is 2.0 plus the owner-custody
 * attestation. 2.3 is 2.2 with anchor references (`AnchorRef`, which can name
 * a ChainAnchorV3 primary or supplement) and S9 priors for the ChainAnchorV2
 * members of E(s) only. 2.4 is 2.3 plus the signed `environment`.
 *
 * Everything the verifier relies on is either recomputed from evidence the
 * pack carries (Besu headers with committed seals, Merkle-Patricia proofs of
 * transactions and receipts, the validator-history entries, Merkle paths to
 * anchored roots) or read from Ethereum through the verifier user's own RPC.
 * Nothing in the pack is trusted because the pack says so; the issuer
 * signature only binds the bundle to Witnium.
 *
 * Hex is lowercase and 0x-prefixed throughout.
 */

export type Hex = `0x${string}`;
export type Bytes32 = Hex;
export type Address = Hex;

export type RegistryVersion = 2 | 3 | 4 | 5;

/** A Besu block header exactly as `eth_getBlockByNumber` returns it. */
export interface BesuHeader {
  number: Hex;
  hash: Bytes32;
  parentHash: Bytes32;
  sha3Uncles: Bytes32;
  miner: Address;
  stateRoot: Bytes32;
  transactionsRoot: Bytes32;
  receiptsRoot: Bytes32;
  logsBloom: Hex;
  difficulty: Hex;
  gasLimit: Hex;
  gasUsed: Hex;
  timestamp: Hex;
  extraData: Hex;
  mixHash: Bytes32;
  nonce: Hex;
  baseFeePerGas?: Hex;
  withdrawalsRoot?: Bytes32;
  blobGasUsed?: Hex;
  excessBlobGas?: Hex;
  parentBeaconBlockRoot?: Bytes32;
  requestsHash?: Bytes32;
}

/**
 * One transaction and its receipt, each proven against its block header:
 * `transaction` (the canonical, type-prefixed encoding) under
 * transactionsRoot and `receipt` under receiptsRoot, both at key
 * rlp(txIndex).
 */
export interface EvidenceTransaction {
  blockNumber: number;
  txIndex: number;
  transaction: Hex;
  transactionProof: Hex[];
  receipt: Hex;
  receiptProof: Hex[];
}

export interface GenesisEntry {
  index: 0;
  activationHeight: 0;
  activationHeaderHash: Bytes32;
  validators: Address[];
}

export interface TransitionEntry {
  index: number;
  voteHeight: number;
  voteHeaderHash: Bytes32;
  activationHeight: number;
  activationHeaderHash: Bytes32;
  validators: Address[];
}

export type HistoryEntry = GenesisEntry | TransitionEntry;

/** A path in a leaf-v1/v2 anchor tree. positions[i]: the sibling is on the right. */
export interface MerklePath {
  siblings: Bytes32[];
  positions: boolean[];
}

export interface PriorHistoryProof extends MerklePath {
  anchorId: number;
}

/**
 * One anchor that includes the witness. The anchored root, period,
 * checkpoint and Ethereum time are read from the anchor contract, never
 * from the pack.
 */
export interface Inclusion {
  ethereumChainId: number;
  anchorContract: Address;
  anchorId: number;
  witnessProof: MerklePath;
  /** The anchor's validator-history leaf; null for anchors that carry none. */
  historyProof: MerklePath | null;
  /** S9: the history leaf of every history-bearing anchor before this one. */
  priorHistoryProofs: PriorHistoryProof[];
}

/**
 * Pack 2.3: which anchor entry an inclusion refers to. A ChainAnchorV3
 * entry is named by its start; its end is read from the contract.
 */
export type AnchorRef =
  | { kind: 'chain-anchor-v1' | 'chain-anchor-v2'; anchorId: number }
  | { kind: 'chain-anchor-v3'; periodStart: number; entry: 'primary' | { supplementIndex: number } };

/**
 * Pack 2.3: the history leaf of one ChainAnchorV2 anchor of E(s). The
 * ChainAnchorV3 members of E(s) need none: their history is read from
 * their events, which the contract checked against their roots.
 */
export interface PriorHistoryProof23 extends MerklePath {
  anchorContract: Address;
  anchor: { kind: 'chain-anchor-v2'; anchorId: number };
}

/** Pack 2.3 inclusion. */
export interface Inclusion23 {
  ethereumChainId: number;
  anchorContract: Address;
  anchor: AnchorRef;
  witnessProof: MerklePath;
  /**
   * The history leaf's path for a history-bearing ChainAnchorV2 anchor;
   * null for ChainAnchorV3 (its event carries the history) and for anchors
   * without a history leaf.
   */
  historyProof: MerklePath | null;
  /** S9: the ChainAnchorV2 members of E(s), in log order. */
  priorHistoryProofs: PriorHistoryProof23[];
}

export interface PackMethodology {
  statementVersion: '2.0';
  statementSha256: string;
  statement: string;
}

export interface PackIssuer {
  name: string;
  publicKey: Bytes32;
  validFrom: number;
  validUntil: number | null;
  signature: Hex;
  canonicalBytesSha256: string;
}

export type AttestationPurpose = 'user-permanent' | 'dashboard' | 'mcp-ephemeral';

export interface IdentityAttestation {
  pubkey: Bytes32;
  userId: string;
  orgId: string;
  contractAddress: Address;
  purpose: AttestationPurpose;
  validFromBlock: number;
  validUntilBlock: number | null;
  oauthGrantId: string | null;
  oauthClientId: string | null;
  issuedAt: string;
  attesterPubkey: Bytes32;
  signature: Hex;
}

/**
 * Pack 2.2, from verify 1.3.0: a key Witnium Vault signs with on a
 * person's behalf (accounts' `witnium-vault` key). `userId` is that
 * person; `oauthClientId` is the Witnium Vault backend that acted;
 * `authorizationId` is the person's witnessing authorization. It never
 * states that the person signed.
 */
export interface WitniumVaultAttestation {
  pubkey: Bytes32;
  userId: string;
  orgId: string;
  contractAddress: Address;
  purpose: 'witnium-vault';
  onBehalfOf: true;
  authorizationId: string;
  validFromBlock: number;
  validUntilBlock: number | null;
  oauthGrantId: null;
  oauthClientId: string;
  issuedAt: string;
  attesterPubkey: Bytes32;
  signature: Hex;
}

/**
 * Pack 2.2: Witnium's signed statement of who held the registry's owner
 * key (accounts' identity attester, RFC 8785 canonical bytes minus
 * `signature`). Non-null exactly for v5 registries.
 */
export interface OwnerCustodyAttestation {
  kind: 'owner-custody';
  contractAddress: Address;
  ownerKey: Bytes32;
  scheme: 'ed25519';
  /** `vendor-managed`: Witnium held it. `customer-declared`: Witnium declares it never received it. */
  custody: 'vendor-managed' | 'customer-declared';
  validFromBlock: number;
  validUntilBlock: number | null;
  issuedAt: string;
  attesterPubkey: Bytes32;
  signature: Hex;
}

export interface PackWitness {
  besuChainId: number;
  contractAddress: Address;
  registryVersion: RegistryVersion;
  witnessId: Bytes32;
  /** Position of the createWitness transaction among `evidence.transactions`. */
  creationBlock: number;
  creationTxIndex: number;
}

export interface VerificationPack {
  packVersion: '2.0';
  witness: PackWitness;
  evidence: {
    headers: BesuHeader[];
    transactions: EvidenceTransaction[];
  };
  validatorHistory: HistoryEntry[];
  inclusions: Inclusion[];
  /**
   * Accounts' identity attestations for the signer keys that have one, or
   * null when the pack was issued without identity (public packs, SPEC.md §8).
   * Identity is never needed to verify existence, signing or anchoring.
   */
  identityAttestations: IdentityAttestation[] | null;
  methodology: PackMethodology;
  issuer: PackIssuer;
}

export interface PackMethodology22 {
  statementVersion: '2.2';
  statementSha256: string;
  statement: string;
}

/** Pack 2.2 = pack 2.0 + `ownerCustodyAttestation`. */
export interface VerificationPack22 {
  packVersion: '2.2';
  witness: PackWitness;
  evidence: {
    headers: BesuHeader[];
    transactions: EvidenceTransaction[];
  };
  validatorHistory: HistoryEntry[];
  inclusions: Inclusion[];
  identityAttestations: Array<IdentityAttestation | WitniumVaultAttestation> | null;
  ownerCustodyAttestation: OwnerCustodyAttestation | null;
  methodology: PackMethodology22;
  issuer: PackIssuer;
}

export interface PackMethodology23 {
  statementVersion: '2.3';
  statementSha256: string;
  statement: string;
}

/**
 * Pack 2.3 = pack 2.2 with anchor references that can name ChainAnchorV3
 * entries (SPEC §5.2). Pack 2.1 had the same references for a ChainAnchorV3
 * of whole UTC days, was never issued, and is no longer accepted.
 */
export interface VerificationPack23 {
  packVersion: '2.3';
  witness: PackWitness;
  evidence: {
    headers: BesuHeader[];
    transactions: EvidenceTransaction[];
  };
  validatorHistory: HistoryEntry[];
  inclusions: Inclusion23[];
  identityAttestations: Array<IdentityAttestation | WitniumVaultAttestation> | null;
  ownerCustodyAttestation: OwnerCustodyAttestation | null;
  methodology: PackMethodology23;
  issuer: PackIssuer;
}

/** Where the issuer says a pack's evidence comes from (SPEC.md §4.0). */
export type Environment = 'live' | 'sandbox';

export interface PackMethodology24 {
  statementVersion: '2.4';
  statementSha256: string;
  statement: string;
}

/**
 * Pack 2.4 = pack 2.3 + `environment`, inside the signed body. Packs 2.0 to
 * 2.3 are production (`live`) evidence by definition (SPEC.md §4.0).
 */
export interface VerificationPack24 extends Omit<VerificationPack23, 'packVersion' | 'methodology'> {
  packVersion: '2.4';
  environment: Environment;
  methodology: PackMethodology24;
}
