/**
 * Pack 2.2's owner-custody attestation (SPEC.md §4.6): who held the
 * registry's owner key, as Witnium attests it. Checked offline:
 *   - presence is fixed by the registry version: v5 must carry one, any
 *     other version none;
 *   - a trusted attester (the identity attesters) signed the RFC 8785
 *     canonical attestation;
 *   - it names this registry, the owner key the authenticated deployment
 *     set, and the deployment's block as the start of its window (V5 has no
 *     owner rotation, so the window is open), and the witness lies in it.
 * Any failure makes the pack invalid.
 */
import { CanonicalizationError, canonicalize } from './canonical-json';
import { ed25519Verify } from './ed25519';
import type { OwnerCustodyAttestation } from './pack-types';
import type { TrustedEd25519Key } from './trust-config';

export type OwnerCustody =
  | { attestation: 'none' }
  | { attestation: 'valid'; custody: OwnerCustodyAttestation['custody']; attesterPublicKey: string };

export class OwnerCustodyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'OwnerCustodyError';
  }
}

export function checkOwnerCustody(
  att: OwnerCustodyAttestation | null,
  ctx: {
    registryVersion: number;
    contract: string;
    /** The owner key the authenticated deployment set (hex, no 0x), null before v3. */
    deployedOwnerKey: string | null;
    deploymentBlock: number;
    witnessBlock: number;
  },
  trusted: readonly TrustedEd25519Key[],
): OwnerCustody {
  if (ctx.registryVersion !== 5) {
    if (att !== null) throw new OwnerCustodyError(`a v${ctx.registryVersion} registry carries no owner-custody attestation`);
    return { attestation: 'none' };
  }
  if (att === null) throw new OwnerCustodyError('a v5 registry\'s pack 2.2 must carry its owner-custody attestation');
  const key = trusted.find((k) => k.publicKey === att.attesterPubkey.toLowerCase());
  if (!key) throw new OwnerCustodyError(`owner-custody attester ${att.attesterPubkey} is not in the trust configuration`);
  const { signature, ...body } = att;
  let canonical: string;
  try {
    canonical = canonicalize(body);
  } catch (e) {
    if (e instanceof CanonicalizationError) throw new OwnerCustodyError(`the owner-custody attestation has no canonical form: ${e.message}`);
    throw e;
  }
  if (!ed25519Verify(new TextEncoder().encode(canonical), signature, key.publicKey)) {
    throw new OwnerCustodyError('the owner-custody attestation signature does not verify');
  }
  if (att.contractAddress.toLowerCase() !== ctx.contract) {
    throw new OwnerCustodyError(`the owner-custody attestation names registry ${att.contractAddress}`);
  }
  if (ctx.deployedOwnerKey === null || att.ownerKey.slice(2).toLowerCase() !== ctx.deployedOwnerKey.toLowerCase()) {
    throw new OwnerCustodyError('the owner-custody attestation names another owner key than the registry\'s deployment');
  }
  if (att.validFromBlock !== ctx.deploymentBlock) {
    throw new OwnerCustodyError(`the owner-custody attestation starts at block ${att.validFromBlock}, the registry was deployed in block ${ctx.deploymentBlock}`);
  }
  if (att.validUntilBlock !== null) throw new OwnerCustodyError('a v5 owner key has no end: validUntilBlock must be null');
  if (ctx.witnessBlock < att.validFromBlock) throw new OwnerCustodyError('the witness precedes the owner-custody window');
  return { attestation: 'valid', custody: att.custody, attesterPublicKey: key.publicKey };
}
