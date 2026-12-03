/**
 * Identity attestations: accounts' signed statements binding an on-chain
 * signing key to a user, an organization and a registry for a block window.
 *
 * Per signer the result is:
 *   - 'none': the pack carries no attestation for the key (accounts had
 *     none registered when the pack was built);
 *   - valid: a trusted attester signed the RFC 8785 canonical attestation,
 *     it names this registry, and the witness block is inside
 *     [validFromBlock, validUntilBlock);
 * A present attestation that fails any check makes the pack invalid, as
 * does an attestation for a key that is not a witness signer, or two for
 * one key.
 *
 * A `witnium-vault` attestation (pack 2.2, from 1.3.0) says Witnium Vault
 * signed on the person's behalf under a witnessing authorization; the
 * result keeps that apart from a key the person signs with.
 */

import { CanonicalizationError, canonicalize } from './canonical-json';
import { ed25519Verify } from './ed25519';
import type { IdentityAttestation, WitniumVaultAttestation } from './pack-types';
import type { TrustedEd25519Key } from './trust-config';

export type SignerIdentity =
  | { pubKey: string; attestation: 'none' }
  | {
      pubKey: string;
      attestation: 'valid';
      userId: string;
      orgId: string;
      purpose: IdentityAttestation['purpose'];
      oauthGrantId: string | null;
      oauthClientId: string | null;
      attesterPublicKey: string;
    }
  | {
      pubKey: string;
      attestation: 'valid';
      /** The person Witnium Vault signed for; never the signer. */
      userId: string;
      orgId: string;
      purpose: 'witnium-vault';
      onBehalfOf: true;
      authorizationId: string;
      oauthGrantId: null;
      /** The Witnium Vault backend that acted. */
      oauthClientId: string;
      attesterPublicKey: string;
    };

export class AttestationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AttestationError';
  }
}

/**
 * @param signers witness signer keys (hex, no 0x), in calldata order
 * @param contract the registry address (lowercase)
 * @param witnessBlock the authenticated creation block
 */
export function checkIdentityAttestations(
  attestations: ReadonlyArray<IdentityAttestation | WitniumVaultAttestation>,
  signers: readonly string[],
  contract: string,
  witnessBlock: number,
  trusted: readonly TrustedEd25519Key[],
): SignerIdentity[] {
  const byKey = new Map<string, IdentityAttestation | WitniumVaultAttestation>();
  for (const att of attestations) {
    const key = att.pubkey.slice(2).toLowerCase();
    if (byKey.has(key)) throw new AttestationError(`two identity attestations for key ${att.pubkey}`);
    if (!signers.includes(key)) throw new AttestationError(`identity attestation for ${att.pubkey}, which is not a witness signer`);
    byKey.set(key, att);
  }
  return signers.map((signer): SignerIdentity => {
    const att = byKey.get(signer);
    if (!att) return { pubKey: signer, attestation: 'none' };
    if (att.contractAddress.toLowerCase() !== contract) {
      throw new AttestationError(`identity attestation for ${att.pubkey} names registry ${att.contractAddress}`);
    }
    const key = trusted.find((k) => k.publicKey === att.attesterPubkey.toLowerCase());
    if (!key) throw new AttestationError(`identity attester ${att.attesterPubkey} is not in the trust configuration`);
    const { signature, ...body } = att;
    let canonical: string;
    try {
      canonical = canonicalize(body);
    } catch (e) {
      if (e instanceof CanonicalizationError) {
        throw new AttestationError(`identity attestation for ${att.pubkey} has no canonical form: ${e.message}`);
      }
      throw e;
    }
    if (!ed25519Verify(new TextEncoder().encode(canonical), signature, key.publicKey)) {
      throw new AttestationError(`identity attestation signature for ${att.pubkey} does not verify`);
    }
    if (witnessBlock < att.validFromBlock || (att.validUntilBlock !== null && witnessBlock >= att.validUntilBlock)) {
      throw new AttestationError(
        `witness block ${witnessBlock} is outside the attestation window [${att.validFromBlock}, ${att.validUntilBlock ?? '∞'}) for ${att.pubkey}`,
      );
    }
    if (att.purpose === 'witnium-vault') {
      return {
        pubKey: signer,
        attestation: 'valid',
        userId: att.userId,
        orgId: att.orgId,
        purpose: att.purpose,
        onBehalfOf: true,
        authorizationId: att.authorizationId,
        oauthGrantId: null,
        oauthClientId: att.oauthClientId,
        attesterPublicKey: key.publicKey,
      };
    }
    return {
      pubKey: signer,
      attestation: 'valid',
      userId: att.userId,
      orgId: att.orgId,
      purpose: att.purpose,
      oauthGrantId: att.oauthGrantId,
      oauthClientId: att.oauthClientId,
      attesterPublicKey: key.publicKey,
    };
  });
}
