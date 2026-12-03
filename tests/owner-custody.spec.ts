/**
 * Pack 2.2 (SPEC.md §4.6): the chain-API fixture (a v5 pack 2.0) turned into
 * 2.2 with an owner-custody attestation and re-issued under test keys. A
 * valid attestation verifies and sets the custody line and the residual
 * trust; every binding failure makes the pack invalid; 2.0 stays as it was.
 */
import { createHash, generateKeyPairSync, sign, type KeyObject } from 'crypto';
import { readFileSync } from 'fs';
import { join } from 'path';
import { JsonRpcEthereumClient } from '../src/anchors';
import { canonicalize } from '../src/canonical-json';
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

let ownerKey: string;
let deploymentBlock: number;

let rpc: Awaited<ReturnType<typeof rpcServer>>;
const verify = (p: unknown) => verifyPack(p, { trust, ethereum: new Map([[1, new JsonRpcEthereumClient(rpc.url)]]) });

beforeAll(async () => {
  rpc = await rpcServer(1);
  const base = await verify(issue(pack20));
  expect(base.reason).toBeNull();
  expect(base.verdict).toBe("verified");
  ownerKey = base.witness!.registry.ownerKey as string;
  deploymentBlock = base.witness!.registry.deployedAt.block;
});

function attestation(patch: Record<string, unknown> = {}, signer = attester) {
  const body = {
    kind: 'owner-custody',
    contractAddress: pack20.witness.contractAddress,
    ownerKey: `0x${ownerKey}`,
    scheme: 'ed25519',
    custody: 'vendor-managed',
    validFromBlock: deploymentBlock,
    validUntilBlock: null,
    issuedAt: '2026-11-01T00:00:00.000Z',
    attesterPubkey: signer.pub,
    ...patch,
  };
  return { ...body, signature: signHex(signer.priv, canonicalize(body)) };
}

function pack22(att: unknown) {
  const statement = `${pack20.methodology.statement.replace('pack 2.0', 'pack 2.2')}\n\nOwner custody (pack 2.2): the pack carries Witnium's signed statement of who held the registry's owner key.`;
  return issue({
    ...pack20,
    packVersion: '2.2',
    ownerCustodyAttestation: att,
    methodology: { statementVersion: '2.2', statementSha256: sha256(statement), statement },
  });
}

afterAll(() => new Promise<void>((r) => rpc.server.close(() => r())));

describe('pack 2.2 owner custody', () => {
  it('verifies a vendor-managed attestation and states its residual trust', async () => {
    const result = await verify(pack22(attestation()));
    expect(result.reason).toBeNull();
    expect(result.verdict).toBe('verified');
    expect(result.ownerCustody).toEqual({ attestation: 'valid', custody: 'vendor-managed', attesterPublicKey: attester.pub });
    expect(result.residualTrust.at(-1)).toMatch(/^Witnium held the owner key/);
  });

  it('a customer-declared attestation gets the declaration wording', async () => {
    const result = await verify(pack22(attestation({ custody: 'customer-declared' })));
    expect(result.verdict).toBe('verified');
    expect(result.residualTrust.at(-1)).toMatch(/^Witnium declares that it did not receive the owner private key/);
  });

  it.each([
    ['a flipped custody', () => {
      const a = attestation();
      return { ...a, custody: 'customer-declared' };
    }, /signature does not verify/],
    ['another registry', () => attestation({ contractAddress: `0x${'1'.repeat(40)}` }), /names registry/],
    ['another owner key', () => attestation({ ownerKey: `0x${'2'.repeat(64)}` }), /another owner key/],
    ['a wrong start block', () => attestation({ validFromBlock: deploymentBlock + 1 }), /starts at block/],
    ['a closed window', () => attestation({ validUntilBlock: deploymentBlock + 100 }), /validUntilBlock must be null/],
    ['an untrusted attester', () => attestation({}, keyPair()), /not in the trust configuration/],
    ['a missing attestation on a v5 registry', () => null, /must carry its owner-custody attestation/],
  ])('is invalid with %s', async (_label, make, reason) => {
    const result = await verify(pack22(make()));
    expect(result.verdict).toBe('invalid');
    expect(result.reason).toMatch(reason);
  });

  it('checks the attestation of a public pack too (no identity)', async () => {
    const pub = pack22({ ...attestation({ ownerKey: `0x${'3'.repeat(64)}` }) });
    const publicPack = issue({ ...(pub as Record<string, unknown>), identityAttestations: null });
    const result = await verify(publicPack);
    expect(result.verdict).toBe('invalid');
    expect(result.reason).toMatch(/another owner key/);
  });

  it('leaves a 2.0 pack as it was: no custody claim, the generic line', async () => {
    const result = await verify(issue(pack20));
    expect(result.verdict).toBe('verified');
    expect(result.ownerCustody).toEqual({ attestation: 'none' });
    expect(result.residualTrust.at(-1)).toMatch(/^Key custody:/);
  });

  it('refuses a 2.0 pack that carries the 2.2 field (exact schemas)', async () => {
    const result = await verify(issue({ ...pack20, ownerCustodyAttestation: attestation() }));
    expect(result.verdict).toBe('invalid');
    expect(result.reason).toMatch(/pack-schema\.v2:/);
  });
});
