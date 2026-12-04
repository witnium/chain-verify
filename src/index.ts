/**
 * @witnium/chain-verify: independent verification of Witnium verification
 * packs 2.0, 2.2, 2.3 and 2.4. See SPEC.md for the formats and every rule the
 * verifier applies.
 */

export {
  verifyPack,
  describeRef,
  ethereumNetwork,
  residualTrustFor,
  RESIDUAL_TRUST,
  SANDBOX_LABEL,
  METHODOLOGY_VERSION,
  LOG_RANGE,
} from './verify';
export type { VerifyOptions } from './verify';
export { parseTrustConfig } from './trust-config';
export type { TrustConfig, TrustedAnchor, TrustedEd25519Key, AnchorKind } from './trust-config';
export { JsonRpcEthereumClient, EthereumRpcError } from './anchors';
export type { EthereumClient, OnChainAnchor, BlockTag, EthLog, V3PrimaryEntry, V3SupplementEntry } from './anchors';
export type * from './result-types';
export type * from './pack-types';
export type { SignerIdentity } from './attestations';
export type { OwnerCustody } from './owner-custody';
export type { RegistryCodePin } from './registry';
