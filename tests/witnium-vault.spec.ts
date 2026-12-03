/**
 * Witnium Vault attestations (pack 2.2, from 1.3.0): the chain-API fixture
 * turned into 2.2 with an owner-custody attestation and a `witnium-vault`
 * identity attestation for its signer, re-issued under test keys. A valid
 * one is reported as Witnium Vault acting on the person's behalf, never as
 * the person's own key; a tampered or out-of-window one makes the pack
 * invalid; 2.0 packs can't carry one.
 */
import { createHash, generateKeyPairSync, sign, type KeyObject } from 'crypto';
import { readFileSync } from 'fs';
import { join } from 'path';
import { JsonRpcEthereumClient } from '../src/anchors';
import { canonicalize } from '../src/canonical-json';
import { render } from '../src/cli';
import { parseTrustConfig } from '../src/trust-config';
import { verifyPack } from '../src/verify';
import { rpcServer } from './rpc-stub';

const fixture = (name: string) => JSON.parse(readFileSync(join(__dirname, 'fixtures', name), 'utf8'));
const pack20 = fixture('pack.json');

function keyPair(): { pub: string; priv: KeyObject } {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  return { pub: `0x${Buffer.from(spki.subarray(spki.length - 32)).toString('hex')}`, priv: privateKey };
}

const issuer = keyPair();
const attester = keyPair();
const signHex = (priv: KeyObject, text: string) => `0x${sign(null, Buffer.from(text), priv).toString('hex')}`;
const sha256 = (s: string) => createHash('sha256').update(s).digest('hex');

const trustRaw = fixture('trust.json');
const trust = parseTrustConfig({
  ...trustRaw,
  issuers: [{ publicKey: issuer.pub, role: 'current' }],
  identityAttesters: [{ publicKey: attester.pub, role: 'current' }],
});

/** Re-issue a pack body under the test issuer. */
function issue(body: Record<string, unknown>) {
  const { issuer: old, ...rest } = body as { issuer: Record<string, unknown> };
  const canonical = canonicalize(rest);
  return {
    ...rest,
    issuer: { ...old, publicKey: issuer.pub, canonicalBytesSha256: sha256(canonical), signature: signHex(issuer.priv, canonical) },
  };
}

const signed = (body: Record<string, unknown>, signer = attester) => ({ ...body, signature: signHex(signer.priv, canonicalize(body)) });

let signerKey: string;
/** The fixture witness's other signers, which have no attestation. */
let otherSigners: string[];
let witnessBlock: number;
let ownerCustody: Record<string, unknown>;

let rpc: Awaited<ReturnType<typeof rpcServer>>;
const verify = (p: unknown) => verifyPack(p, { trust, ethereum: new Map([[1, new JsonRpcEthereumClient(rpc.url)]]) });

beforeAll(async () => {
  rpc = await rpcServer(1);
  const base = await verify(issue(pack20));
  expect(base.verdict).toBe('verified');
  const signers = base.witness!.signers.map((s) => s.pubKey);
  signerKey = signers[0];
  otherSigners = signers.slice(1);
  witnessBlock = pack20.witness.creationBlock;
  ownerCustody = signed({
    kind: 'owner-custody',
    contractAddress: pack20.witness.contractAddress,
    ownerKey: `0x${base.witness!.registry.ownerKey as string}`,
    scheme: 'ed25519',
    custody: 'vendor-managed',
    validFromBlock: base.witness!.registry.deployedAt.block,
    validUntilBlock: null,
    issuedAt: '2026-11-01T00:00:00.000Z',
    attesterPubkey: attester.pub,
  });
});

afterAll(() => new Promise<void>((r) => rpc.server.close(() => r())));

const AUTHORIZATION = 'a1b2c3d4-0000-4000-8000-000000000001';

function vaultAttestation(patch: Record<string, unknown> = {}, signer = attester) {
  return signed(
    {
      pubkey: `0x${signerKey}`,
      userId: '11111111-1111-4111-8111-111111111111',
      orgId: '22222222-2222-4222-8222-222222222222',
      contractAddress: pack20.witness.contractAddress,
      purpose: 'witnium-vault',
      onBehalfOf: true,
      authorizationId: AUTHORIZATION,
      validFromBlock: witnessBlock - 1,
      validUntilBlock: null,
      oauthGrantId: null,
      oauthClientId: 'witnium-vault-backend',
      issuedAt: '2026-11-11T00:00:00.000Z',
      attesterPubkey: signer.pub,
      ...patch,
    },
    signer,
  );
}

function pack22(attestations: unknown[]) {
  const statement = `${pack20.methodology.statement.replace('pack 2.0', 'pack 2.2')}\n\nOwner custody (pack 2.2): the pack carries Witnium's signed statement of who held the registry's owner key.`;
  return issue({
    ...pack20,
    packVersion: '2.2',
    identityAttestations: attestations,
    ownerCustodyAttestation: ownerCustody,
    methodology: { statementVersion: '2.2', statementSha256: sha256(statement), statement },
  });
}

describe('Witnium Vault attestations', () => {
  it('reports Witnium Vault acting on the person\'s behalf, not the person signing', async () => {
    const result = await verify(pack22([vaultAttestation()]));
    expect(result.reason).toBeNull();
    expect(result.verdict).toBe('verified');
    expect(result.identity).toEqual({
      included: true,
      signers: [
        {
          pubKey: signerKey,
          attestation: 'valid',
          userId: '11111111-1111-4111-8111-111111111111',
          orgId: '22222222-2222-4222-8222-222222222222',
          purpose: 'witnium-vault',
          onBehalfOf: true,
          authorizationId: AUTHORIZATION,
          oauthGrantId: null,
          oauthClientId: 'witnium-vault-backend',
          attesterPublicKey: attester.pub,
        },
        ...otherSigners.map((pubKey) => ({ pubKey, attestation: 'none' })),
      ],
    });
    const text = render(result);
    expect(text).toContain(
      `identity 0x${signerKey}: witnessed by Witnium Vault on behalf of user 11111111-1111-4111-8111-111111111111, org 22222222-2222-4222-8222-222222222222 (authorization ${AUTHORIZATION})`,
    );
    expect(text).not.toMatch(/signed by user/i);
  });

  it('a witness after the key\'s revoke is outside the window', async () => {
    const result = await verify(pack22([vaultAttestation({ validUntilBlock: witnessBlock })]));
    expect(result.verdict).toBe('invalid');
    expect(result.reason).toMatch(/outside the attestation window/);
  });

  it.each([
    ['a swapped person', () => ({ ...vaultAttestation(), userId: '33333333-3333-4333-8333-333333333333' }), /does not verify/],
    ['a swapped authorization', () => ({ ...vaultAttestation(), authorizationId: 'other' }), /does not verify/],
    ['onBehalfOf dropped', () => {
      const { onBehalfOf: _drop, ...rest } = vaultAttestation();
      return rest;
    }, /pack-schema\.v2\.2/],
    ['the purpose relabeled as the person\'s own key', () => ({ ...vaultAttestation(), purpose: 'user-permanent' }), /pack-schema\.v2\.2/],
    ['a grant id', () => vaultAttestation({ oauthGrantId: 'g1' }), /pack-schema\.v2\.2/],
    ['an untrusted attester', () => vaultAttestation({}, keyPair()), /not in the trust configuration/],
  ])('is invalid with %s', async (_label, make, reason) => {
    const result = await verify(pack22([make()]));
    expect(result.verdict).toBe('invalid');
    expect(result.reason).toMatch(reason);
  });

  it('relabeled as the person\'s own key, with the Vault fields stripped, fails the attester signature', async () => {
    const { onBehalfOf: _o, authorizationId: _a, ...rest } = vaultAttestation();
    const relabeled = { ...rest, purpose: 'user-permanent' };
    const result = await verify(pack22([relabeled]));
    expect(result.verdict).toBe('invalid');
    expect(result.reason).toMatch(/does not verify/);
  });

  it('a 2.0 pack can\'t carry one (exact schemas)', async () => {
    const result = await verify(issue({ ...pack20, identityAttestations: [vaultAttestation()] }));
    expect(result.verdict).toBe('invalid');
    expect(result.reason).toMatch(/pack-schema\.v2:/);
  });
});
