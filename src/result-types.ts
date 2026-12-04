import type { SignerIdentity } from './attestations';
import type { AnchorKind } from './trust-config';
import type { OwnerOpKind } from './registry';
import type { AnchorRef, Environment, RegistryVersion } from './pack-types';

/**
 * - verified: every claim in the pack checked out. Read `inclusions[].validatorSet`
 *   and `residualTrust` for what that rests on.
 * - invalid: some claim is false, or the evidence does not establish it.
 * - inconclusive: the verifier could not finish (Ethereum RPC unavailable or
 *   on the wrong chain, or an anchor not yet finalized). Never a success.
 */
import type { OwnerCustody } from './owner-custody';

export type Verdict = 'verified' | 'invalid' | 'inconclusive';

export interface Position {
  block: number;
  txIndex: number;
  /** The log that records the event; null for a v2 deployment, which emits none. */
  logIndex: number | null;
}

export interface SignerFinding {
  pubKey: string;
  /** How the key became a signing key of the registry. */
  authorization: 'constructor' | 'owner-signed-add';
  addedAt: Position;
  /** For owner-signed adds: the registry-address spelling the owner signed. */
  ownerSignatureSpelling: 'lowercase' | 'checksum' | null;
}

export interface OwnerOperationFinding {
  kind: OwnerOpKind;
  nonce: number;
  key: string | null;
  at: Position;
  /** False: the registry wallet executed it without a valid owner signature. */
  ownerSigned: boolean;
}

export interface WitnessFinding {
  contractAddress: string;
  registryVersion: RegistryVersion;
  /**
   * full: witness id, signed payload and signer authorization reconstructed.
   * existence-and-inclusion: v2 registry; the witness id cannot be recomputed
   * from chain data, so only its on-chain existence and anchoring are proven.
   */
  capability: 'full' | 'existence-and-inclusion';
  witnessId: string;
  dataId: string;
  besuBlockNumber: number;
  besuBlockHash: string;
  /** Besu block time (unix seconds), authenticated by the block's committed seals. */
  besuBlockTime: number;
  transactionHash: string;
  previousWitnessId: string | null;
  metadataCommitment: string;
  revealAfter: number;
  drandRound: number;
  /** v2/v3: the time the API recorded in calldata. Not the block time; reported separately. */
  recordedTimestamp: number | null;
  /** v4/v5: user-asserted text, opaque. */
  userTimestamp: string | null;
  /** Witness fields the signer signatures do not cover. */
  unsignedFields: string[];
  signers: SignerFinding[];
  registry: {
    contractId: string;
    authorizedWallet: string;
    ownerKey: string | null;
    deployedAt: Position;
    deploymentTransactionHash: string;
  };
  ownerOperations: OwnerOperationFinding[];
}

export type ValidatorSetFinding =
  | {
      status: 'authenticated';
      /** S9.3 wording for the witness's evidence height. */
      detail: string;
      /** Ethereum time as of which the validator set used is anchored. */
      asOfEthereumTime: number;
    }
  | { status: 'not-authenticated'; reason: string };

export interface InclusionFinding {
  ethereumChainId: number;
  /**
   * The Ethereum network's name from a fixed table of the two Witnium uses
   * (1 "Ethereum mainnet", 11155111 "Sepolia"); null for any other chain id.
   * A public fact about the chain id, not trust.
   */
  network: string | null;
  anchorContract: string;
  kind: AnchorKind;
  /** The anchor entry (pack 2.0 inclusions: kind and anchorId). */
  anchor: AnchorRef;
  /** ChainAnchor v1/V2 anchor id; null for a ChainAnchorV3 entry. */
  anchorId: number | null;
  /**
   * ChainAnchorV3 supplements: the reference kind (LEGACY_ANCHOR, …). A
   * supplement is self-dated: it proves nothing earlier than its own
   * Ethereum time (S2). Null for every other anchor.
   */
  supplementRefKind: string | null;
  /** Ethereum block time of the anchor (the proven upper bound, S2). */
  ethereumTime: number;
  periodStart: number;
  periodEnd: number;
  besuCheckpoint: number;
  /** ethereumTime − periodEnd (S3). */
  lagSeconds: number;
  /**
   * S3: lag above MAX_LAG (3 days), or the anchor more than MAX_LAG + 1 day
   * after the witness's block time.
   */
  lateAnchor: boolean;
  /**
   * S3: ethereumTime − the witness's Besu block time. Ethereum corroborates
   * the validator-asserted block time only to within this window. For a
   * one-day period containing the witness it is at most lag + 1 day.
   */
  corroborationWindowSeconds: number;
  validatorSet: ValidatorSetFinding;
  notes: string[];
}

export interface VerificationResult {
  verdict: Verdict;
  /** Why the verdict is not `verified`. */
  reason: string | null;
  /**
   * Where the evidence comes from, as the issuer signed it (SPEC.md §4.0):
   * `live` (Witnium production) or `sandbox` (the Witnium sandbox: test
   * evidence with no evidentiary value). Packs 2.0 to 2.3 are `live`.
   * Null when verification stopped before the issuer signature verified.
   * A sandbox pack is `verified` only under a sandbox trust configuration:
   * accept production evidence only with `verdict === 'verified' &&
   * environment === 'live'`.
   */
  environment: Environment | null;
  witness: WitnessFinding | null;
  inclusions: InclusionFinding[];
  /**
   * S2: the earliest inclusion's Ethereum time. Pack 2.0 and 2.2 results
   * keep the 2.0 shape; pack 2.3 and 2.4 results also name the anchor entry
   * (`anchor`), whose anchorId is null for a ChainAnchorV3 entry.
   */
  provenUpperBound:
    | { ethereumTime: number; ethereumChainId: number; anchorContract: string; anchorId: number }
    | {
        ethereumTime: number;
        ethereumChainId: number;
        anchorContract: string;
        anchorId: number | null;
        anchor: AnchorRef;
      }
    | null;
  /** S8: the earliest inclusion whose validator set is authenticated, when it differs (shapes as above). */
  earliestAuthenticated:
    | { ethereumTime: number; anchorId: number }
    | { ethereumTime: number; anchorId: number | null; anchor: AnchorRef }
    | null;
  /**
   * Signer identities, or `included: false` when the pack was issued
   * without identity (a public pack). Identity never affects the verdict
   * on existence, signing or anchoring. Null when verification stopped
   * before identity was checked.
   */
  identity: { included: false } | { included: true; signers: SignerIdentity[] } | null;
  /**
   * Packs 2.2 to 2.4: who held the registry's owner key, as Witnium
   * attests it (`none` for pack 2.0 and non-v5 registries). Null when
   * verification stopped before it was checked.
   */
  ownerCustody: OwnerCustody | null;
  /** What a `verified` result still rests on. */
  residualTrust: string[];
}
